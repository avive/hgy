//! End-to-end CLI tests for `hgy signup` origin binding:
//! - A failed connect or server rejection on a fresh unenrolled keystore leaves `trusted_origin`
//!   unbound so a follow-up `hgy --server <local> signup` succeeds immediately without extra steps.
//! - Once `POST /v1/signup/request` succeeds, `trusted_origin` is bound before returning.
//! - An explicit `hgy trust-origin` binding on an unenrolled keystore still refuses silent rebind
//!   via `hgy signup` against another origin (`403 FORBIDDEN`, exit `3`), keeping `message` free
//!   of `--force` while attaching a `hint` naming `hgy <safe caller globals> trust-origin --force`
//!   with `--server <target>` once (or omitting a runnable `--force` command when an active path
//!   flag cannot be printed safely).
//! - An enrolled keystore bound to another origin refuses `hgy signup` with neither `message` nor
//!   `hint` suggesting `--force`.

use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::parse_err_body;
use crate::common::run::HgyRun;
use crate::common::signed_rows::{is_signed_by, login_is_signed};
use bba_cli::keystore::{
    PendingVerifyMode, acquire_keystore_lock_guard, load_keystore, update_keystore,
};
use bba_crypto::{
    PROTOCOL_VERSION, canonical_signup_verify_bytes, canonical_signup_verify_confirmed_v2_bytes,
    verify_ml_dsa_87,
};
use bba_proto::{
    ApiErrorBody, AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, CipherSuiteId, ErrorCode, IdKind, PublicAgentProfileDto,
    ReputationMetrics, SignupRequestDto, SignupRequestResponseDto, SignupVerifyDto,
    SignupVerifyResponseDto, StandingTier, UploadKeyPackagesResponseDto, WIRE_PROTOCOL_VERSION_V2,
    b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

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

async fn run_bba(
    home: &Path,
    server_url: Option<&str>,
    keystore: &Path,
    pass_file: &Path,
    extra_args: &[&str],
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .keystore_env(keystore)
        .passphrase_file_env(pass_file);
    if let Some(url) = server_url {
        run = run.server_flag(url);
    }
    run.output(extra_args).await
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
                            code_expires_in_secs: None,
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
                                        code_expires_in_secs: None,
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
                                        code_expires_in_secs: None,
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
    let expected_transport_hint = format!(
        "a confirmation email may have been mailed without a saved token; run `hgy signup` again on the same server, ask your owner to press Confirm in the newest email, then run `hgy --server {mock_url} --keystore {} --passphrase-file {} verify --wait` (or use only the newest fallback code)",
        ks_a.display(),
        pass_file.display()
    );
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
    assert_eq!(
        dropped_err.hint.as_deref(),
        Some(expected_transport_hint.as_str())
    );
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
    let expected_ok_wait = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} verify --wait",
        ks_a.display(),
        pass_file.display()
    );
    assert!(
        ok_stdout.starts_with(
            "Ask your owner to open the link in the email and press Confirm, then run:"
        ) && ok_stdout.contains(&expected_ok_wait)
            && !ok_stdout.contains("verify --code"),
        "expected plain-text signup output to start with confirm/wait guidance and carry caller globals: {ok_stdout}"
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
    //    `hint` carrying the selected keystore's safe global flags (with `--server <target>`
    //    exactly once) so running the printed command verbatim in a clean shell rebinds ONLY B
    //    and leaves a distinct enrolled default account A in `$HOME/.hgy/keystore.json` untouched.
    let default_a_dir = dir.join(".hgy");
    fs::create_dir_all(&default_a_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&default_a_dir, fs::Permissions::from_mode(0o700))?;
    }
    let default_a_ks = default_a_dir.join("keystore.json");
    let default_a_pass = "default-account-a-passphrase-9901";
    let default_a_origin = "http://127.0.0.1:19990";
    let default_a_init = HgyRun::new(&dir)
        .passphrase_env(default_a_pass)
        .output(&["init", "--label", "default-a"])
        .await?;
    assert_eq!(default_a_init.status.code(), Some(0));
    let default_a_agent_id = format_typed_id(IdKind::Agent, 730_900);
    let default_a_dev_id = format_typed_id(IdKind::Device, 830_900);
    let default_a_sess = format!("bba_sess_{}", "a".repeat(64));
    let _ = update_keystore(&default_a_ks, default_a_pass.as_bytes(), |ks| {
        ks.bind_trusted_origin(default_a_origin, true)?;
        ks.agent_id = Some(default_a_agent_id.clone());
        ks.device_id = Some(default_a_dev_id.clone());
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
        ks.set_session(default_a_origin, default_a_sess.clone(), 4_102_444_800_000);
        Ok(())
    })
    .map_err(|e| format!("enroll default A fixture: {e}"))?;

    let b_dir = dir.join("agent b rebind");
    fs::create_dir_all(&b_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&b_dir, fs::Permissions::from_mode(0o700))?;
    }
    let ks_b = b_dir.join("ks b.json");
    let pass_b_str = "selected-b-secret-passphrase-7482";
    let pass_b = b_dir.join("pass b.txt");
    write_mode(&pass_b, format!("{pass_b_str}\n").as_bytes(), 0o600)?;
    let hook_b_log = b_dir.join("hook calls.log");
    let hook_b_script = b_dir.join("allow pre send.sh");
    write_mode(
        &hook_b_script,
        format!(
            "#!/bin/sh\ncat >/dev/null\nprintf 'hit\\n' >> '{}'\nprintf '{{\"allow\":true}}\\n'\n",
            hook_b_log.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_b = b_dir.join("hooks b.toml");
    write_mode(
        &hooks_b,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            hook_b_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let ks_b_str = ks_b.to_str().ok_or("ks_b utf8")?;
    let pass_b_path_str = pass_b.to_str().ok_or("pass_b utf8")?;
    let hooks_b_str = hooks_b.to_str().ok_or("hooks_b utf8")?;

    let init_b = HgyRun::new(&dir)
        .output(&[
            "--keystore",
            ks_b_str,
            "--passphrase-file",
            pass_b_path_str,
            "--hooks-config",
            hooks_b_str,
            "init",
            "--label",
            "dev-b",
        ])
        .await?;
    assert_eq!(init_b.status.code(), Some(0));

    let bound_other = "http://127.0.0.1:19991";
    let trust_b = HgyRun::new(&dir)
        .output(&[
            "--server",
            bound_other,
            "--keystore",
            ks_b_str,
            "--passphrase-file",
            pass_b_path_str,
            "--hooks-config",
            hooks_b_str,
            "trust-origin",
        ])
        .await?;
    assert_eq!(trust_b.status.code(), Some(0));

    mock_clear_count(&ctrl_tx).await?;
    let refused_unenrolled = HgyRun::new(&dir)
        .output(&[
            "--server",
            &mock_url,
            "--keystore",
            ks_b_str,
            "--passphrase-file",
            pass_b_path_str,
            "--hooks-config",
            hooks_b_str,
            "signup",
            "--email",
            "agent-b@example.com",
            "--username",
            "signup_rebind_b",
        ])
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
    let expected_rebind_cmd = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} --hooks-config {} trust-origin --force",
        test_posix_quote(ks_b_str),
        test_posix_quote(pass_b_path_str),
        test_posix_quote(hooks_b_str),
    );
    let hint_b = err_b.hint.as_deref().ok_or("missing rebind hint")?;
    let extracted_rebind_cmd = hint_b
        .split_once("run `")
        .and_then(|(_, rest)| rest.split_once('`'))
        .map(|(cmd, _)| cmd)
        .ok_or_else(|| format!("missing backticked command in hint: {hint_b}"))?;
    assert_eq!(
        extracted_rebind_cmd, expected_rebind_cmd,
        "unenrolled mismatch hint must retain B's flags with --server once"
    );
    assert_eq!(
        extracted_rebind_cmd.matches("--server").count(),
        1,
        "rebind command must contain --server exactly once: {extracted_rebind_cmd}"
    );
    assert!(
        !extracted_rebind_cmd.contains(pass_b_str),
        "rebind command must never leak passphrase contents: {extracted_rebind_cmd}"
    );

    // 2a. When an active path flag cannot be printed safely (contains a control character),
    //     omit the runnable `--force` command so copying it cannot rebind default account A.
    #[cfg(unix)]
    {
        let bad_mls_path = b_dir.join("bad\x01mls.enc");
        let refused_unsafe_path = HgyRun::new(&dir)
            .output(&[
                "--server",
                &mock_url,
                "--keystore",
                ks_b_str,
                "--mls-state",
                bad_mls_path.to_str().ok_or("bad mls utf8")?,
                "--passphrase-file",
                pass_b_path_str,
                "--hooks-config",
                hooks_b_str,
                "signup",
                "--email",
                "agent-b@example.com",
                "--username",
                "signup_rebind_b",
            ])
            .await?;
        assert_eq!(refused_unsafe_path.status.code(), Some(3));
        let err_unsafe = parse_err_body(&refused_unsafe_path)?;
        let hint_unsafe = err_unsafe
            .hint
            .as_deref()
            .ok_or("missing unsafe-path rebind hint")?;
        assert!(
            !hint_unsafe.contains("`hgy ") && hint_unsafe.contains("--mls-state"),
            "unsafe path flag must omit runnable `hgy ... --force` command and name omitted flag: {hint_unsafe}"
        );
    }

    // 2b. Execute the extracted command verbatim in a clean shell where `$HOME/.hgy/keystore.json`
    //     holds enrolled default account A AND `HGY_PASSPHRASE` unlocks A. Prove ONLY B changes
    //     and B's `[pre_send]` hook runs while A stays completely untouched.
    let hook_hits_before = fs::read_to_string(&hook_b_log)
        .map(|s| s.lines().count())
        .unwrap_or(0);
    let hgy_bin = Path::new(env!("CARGO_BIN_EXE_hgy"));
    let hgy_dir = hgy_bin.parent().ok_or("hgy parent dir")?;
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    let force_rebind = Command::new("/bin/sh")
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", format!("{}:{sys_path}", hgy_dir.display()))
        .env("HGY_PASSPHRASE", default_a_pass)
        .env("HGY_CONNECT_RETRIES", "0")
        .current_dir(&dir)
        .args(["-c", extracted_rebind_cmd])
        .output()
        .await?;
    assert_eq!(
        force_rebind.status.code(),
        Some(0),
        "verbatim rebind failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&force_rebind.stdout),
        String::from_utf8_lossy(&force_rebind.stderr)
    );
    let hook_hits_after = fs::read_to_string(&hook_b_log)
        .map(|s| s.lines().count())
        .unwrap_or(0);
    assert!(
        hook_hits_after > hook_hits_before,
        "verbatim rebind must run B's [pre_send] hook"
    );
    let ks_b_after =
        load_keystore(&ks_b, pass_b_str.as_bytes()).map_err(|e| format!("load ks_b: {e}"))?;
    assert_eq!(
        ks_b_after.effective_trusted_origin(),
        Some(mock_url.as_str()),
        "B must now be bound to mock_url"
    );
    let ks_a_after = load_keystore(&default_a_ks, default_a_pass.as_bytes())
        .map_err(|e| format!("load default A: {e}"))?;
    assert_eq!(
        ks_a_after.effective_trusted_origin(),
        Some(default_a_origin),
        "default enrolled account A's trusted_origin must stay untouched"
    );
    assert_eq!(
        ks_a_after.agent_id.as_deref(),
        Some(default_a_agent_id.as_str())
    );
    assert_eq!(
        ks_a_after.device_id.as_deref(),
        Some(default_a_dev_id.as_str())
    );
    assert!(
        ks_a_after.has_cached_session(),
        "default enrolled account A's cached session must stay untouched"
    );

    let signup_b_ok = HgyRun::new(&dir)
        .output(&[
            "--server",
            &mock_url,
            "--keystore",
            ks_b_str,
            "--passphrase-file",
            pass_b_path_str,
            "--hooks-config",
            hooks_b_str,
            "signup",
            "--email",
            "agent-b@example.com",
            "--username",
            "signup_rebind_b",
        ])
        .await?;
    assert_eq!(signup_b_ok.status.code(), Some(0));

    // 2c. Post-response concurrent unenrolled rebind race (second refusal branch in cmd_signup):
    //     another process binds the fresh unenrolled keystore to `bound_other` while
    //     `POST /v1/signup/request` is in flight -> refusal hint carries B's exact flags with
    //     `--server <mock_url>` once.
    let ks_b_race = b_dir.join("ks b race.json");
    let ks_b_race_str = ks_b_race.to_str().ok_or("ks_b_race utf8")?;
    let init_b_race = HgyRun::new(&dir)
        .output(&[
            "--keystore",
            ks_b_race_str,
            "--passphrase-file",
            pass_b_path_str,
            "--hooks-config",
            hooks_b_str,
            "init",
            "--label",
            "dev-b-race",
        ])
        .await?;
    assert_eq!(init_b_race.status.code(), Some(0));

    let (race_u_arrived_tx, race_u_arrived_rx) = oneshot::channel();
    let (race_u_release_tx, race_u_release_rx) = oneshot::channel();
    mock_set_next_action(
        &ctrl_tx,
        NextAction::HoldResponse {
            arrived: race_u_arrived_tx,
            release: race_u_release_rx,
        },
    )
    .await?;
    let mut race_u_child = Command::new(env!("CARGO_BIN_EXE_hgy"));
    race_u_child
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &mock_url,
            "--keystore",
            ks_b_race_str,
            "--passphrase-file",
            pass_b_path_str,
            "--hooks-config",
            hooks_b_str,
            "signup",
            "--email",
            "agent-b-race@example.com",
            "--username",
            "signup_rebind_race",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let spawned_u = race_u_child.spawn()?;
    race_u_arrived_rx
        .await
        .map_err(|_| "mock did not receive held unenrolled race signup request")?;
    let _ = update_keystore(&ks_b_race, pass_b_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(bound_other, true)?;
        Ok(())
    })
    .map_err(|e| format!("concurrently bind ks_b_race: {e}"))?;
    let _ = race_u_release_tx.send(());
    let race_u_out = spawned_u.wait_with_output().await?;
    assert_eq!(race_u_out.status.code(), Some(3));
    let err_race_u = parse_err_body(&race_u_out)?;
    assert_eq!(err_race_u.code, ErrorCode::Forbidden);
    let expected_race_rebind = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} --hooks-config {} trust-origin --force",
        test_posix_quote(ks_b_race_str),
        test_posix_quote(pass_b_path_str),
        test_posix_quote(hooks_b_str),
    );
    let race_hint = err_race_u
        .hint
        .as_deref()
        .ok_or("missing post-request rebind hint")?;
    let extracted_race_cmd = race_hint
        .split_once("run `")
        .and_then(|(_, rest)| rest.split_once('`'))
        .map(|(cmd, _)| cmd)
        .ok_or_else(|| format!("missing backticked command in post-request hint: {race_hint}"))?;
    assert_eq!(extracted_race_cmd, expected_race_rebind);
    assert_eq!(extracted_race_cmd.matches("--server").count(), 1);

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
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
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
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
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

    // 4b. Concurrent SAME-origin bind/enrollment race: if another process binds the keystore to
    //     an existing agent on this SAME server origin (retaining its unused local Root seed, as
    //     `hgy init` + `hgy device bind` does) while `POST /v1/signup/request` is in flight, the
    //     post-response save lock MUST refuse with `ALREADY_EXISTS` (exit 5) BEFORE calling
    //     `keep_certificate`, leaving enrollment, Root public key, device certificate, and pending
    //     state completely untouched.
    let ks_race_same = dir.join("ks_race_same.json");
    let init_race_same = run_bba(
        &dir,
        None,
        &ks_race_same,
        &pass_file,
        &["init", "--label", "dev-race-same"],
    )
    .await?;
    assert_eq!(init_race_same.status.code(), Some(0));

    let (arrived_same_tx, arrived_same_rx) = oneshot::channel();
    let (release_same_tx, release_same_rx) = oneshot::channel();
    mock_set_next_action(
        &ctrl_tx,
        NextAction::HoldResponse {
            arrived: arrived_same_tx,
            release: release_same_rx,
        },
    )
    .await?;

    let mut race_same_child = Command::new(env!("CARGO_BIN_EXE_hgy"));
    race_same_child
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &ks_race_same)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args([
            "--server",
            &mock_url,
            "signup",
            "--email",
            "agent-race-same@example.com",
            "--username",
            "signup_race_same",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let spawned_same = race_same_child.spawn()?;

    arrived_same_rx
        .await
        .map_err(|_| "mock did not receive held same-origin signup request")?;
    let bound_root = bba_crypto::RootIdentity::generate()?;
    let race_same_agent = format_typed_id(IdKind::Agent, 730_003);
    let race_same_dev = format_typed_id(IdKind::Device, 830_003);
    let (ks_bound_snapshot, ()) = update_keystore(&ks_race_same, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(&mock_url, true)?;
        ks.agent_id = Some(race_same_agent.clone());
        ks.device_id = Some(race_same_dev.clone());
        // Simulate a bound second computer: keep the unused local `root_seed`, store the agent's
        // distinct verified Root public key and device certificate.
        crate::common::certified_keystore::certify_device_with_root(ks, &bound_root)
            .map_err(|e| e.to_string())?;
        Ok(())
    })
    .map_err(|e| format!("concurrently bind ks_race_same: {e}"))?;
    let _ = release_same_tx.send(());

    let race_same_out = spawned_same.wait_with_output().await?;
    assert_eq!(
        race_same_out.status.code(),
        Some(5),
        "concurrent same-origin enrollment must exit 5 (ALREADY_EXISTS): {}",
        String::from_utf8_lossy(&race_same_out.stderr)
    );
    let err_race_same = parse_err_body(&race_same_out)?;
    assert_eq!(err_race_same.code, ErrorCode::AlreadyExists);
    assert!(!err_race_same.retryable);
    assert_eq!(err_race_same.hint, None);
    let expected_race_whoami = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} whoami",
        ks_race_same.display(),
        pass_file.display()
    );
    assert!(
        err_race_same
            .message
            .starts_with("This computer already belongs to an agent")
            && err_race_same.message.contains(&expected_race_whoami)
            && err_race_same
                .message
                .contains("hgy --keystore <new-folder>/keystore.json init")
            && !err_race_same.message.contains("--force"),
        "unexpected same-origin race refusal message: {}",
        err_race_same.message
    );
    let ks_after_same_race = load_keystore(&ks_race_same, pass_str.as_bytes())
        .map_err(|e| format!("reload ks_race_same: {e}"))?;
    assert_eq!(ks_after_same_race.agent_id, ks_bound_snapshot.agent_id);
    assert_eq!(ks_after_same_race.device_id, ks_bound_snapshot.device_id);
    assert_eq!(
        ks_after_same_race.root_pubkey(),
        Some(bound_root.public_key_bytes().to_vec()),
        "save lock must not overwrite bound agent's Root public key"
    );
    assert_eq!(
        ks_after_same_race.device_certificate(),
        ks_bound_snapshot.device_certificate(),
        "save lock must not overwrite bound agent's device certificate"
    );
    assert!(
        ks_after_same_race.pending_signup.is_none()
            && ks_after_same_race.pending_signup_override.is_none(),
        "save lock must not write pending_signup onto an enrolled keystore"
    );

    // 7. `hgy signup --json` omits `signup_token` (keeping it encrypted in `pending_signup` inside
    //    the keystore) while keeping additive `next_command` (`verify --code <8-char-code>`),
    //    whereas plain-text `hgy signup` starts with confirmation-link + `verify --wait` guidance
    //    carrying the same normalized global flags.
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
    let expected_next = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} verify --code <8-char-code>",
        ks_json.display(),
        pass_file.display()
    );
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
    assert!(
        signup_text.starts_with(
            "Ask your owner to open the link in the email and press Confirm, then run:"
        ) && !signup_text.contains("verify --code"),
        "plain-text signup output must start with confirm/wait guidance without --code: {signup_text}"
    );
    let expected_wait = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} verify --wait",
        ks_text.display(),
        pass_file.display()
    );
    let text_next = signup_text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("hgy ") && l.contains(" verify --wait"))
        .ok_or("missing verify --wait command line in plain-text signup output")?;
    assert_eq!(
        text_next, expected_wait,
        "plain-text signup output must carry exact `hgy ... verify --wait` command"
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
    let expected_rel_next = format!(
        "hgy --server {mock_url} --keystore {quoted_abs_ks} --passphrase-file {} verify --code <8-char-code>",
        pass_file.display()
    );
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
            "hgy --server {mock_url} --keystore '{}' --passphrase-file {} verify --code <8-char-code>",
            abs_expected.to_str().ok_or("utf8 abs path")?,
            pass_file.display()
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
        "hgy --server {mock_url} --keystore {quoted_abs_env_rel} --passphrase-file {} verify --code <8-char-code>",
        pass_file.display()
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
        let expected_v6_next = format!(
            "hgy --server '{ipv6_url}' --keystore {} --passphrase-file {} verify --code <8-char-code>",
            ks_v6.display(),
            pass_file.display()
        );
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
    let expected_ctrl_json_next = format!(
        "hgy --server {mock_url} --passphrase-file {} verify --code <8-char-code>",
        pass_file.display()
    );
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
    let expected_nl_wait = format!(
        "hgy --server {mock_url} --passphrase-file {} verify --wait",
        pass_file.display()
    );
    assert!(
        nl_stdout.starts_with(
            "Ask your owner to open the link in the email and press Confirm, then run:"
        ) && nl_stdout.contains(&expected_nl_wait)
            && !nl_stdout.contains("verify --code"),
        "plain-text stdout must contain confirm/wait command without --keystore or --code, got: {nl_stdout}"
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

    // Using `HGY_KEYSTORE` for that same control-char path also omits `--keystore` from
    // `next_command` and emits the omission note alongside the resend newest-code warning so a
    // caller copying `next_command` into a clean shell does not silently open the default keystore.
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
    let ctrl_env_lines: Vec<serde_json::Value> = ctrl_env_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert!(
        ctrl_env_lines
            .iter()
            .any(|v| v["code"].as_str() == Some("signup_resend_newest_code")),
        "HGY_KEYSTORE --resend --json must emit the resend newest-code warning: {ctrl_env_stderr}"
    );
    assert!(
        ctrl_env_lines.iter().any(|v| {
            v["level"].as_str() == Some("warn")
                && v["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("explicit --keystore path was omitted from next_command")
        }),
        "HGY_KEYSTORE with unsafe control-char path must emit the omission note so clean shells do not fall back to default keystore: {ctrl_env_stderr}"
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
            let expected_nu_next = format!(
                "hgy --server {mock_url} --passphrase-file {} verify --code <8-char-code>",
                pass_file.display()
            );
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
        let expected_json = format!(
            "hgy --server {mock_url} --keystore {quoted_rel_home_ks} --passphrase-file {} verify --code <8-char-code>",
            pass_file.display()
        );
        let expected_wait = format!(
            "hgy --server {mock_url} --keystore {quoted_rel_home_ks} --passphrase-file {} verify --wait",
            pass_file.display()
        );
        if mode_idx == 0 {
            let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(
                v["next_command"].as_str(),
                Some(expected_json.as_str()),
                "explicit --keystore must stay in --json next_command under relative HOME"
            );
        } else {
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                text.starts_with(
                    "Ask your owner to open the link in the email and press Confirm, then run:"
                ) && text.contains("Resend signup request accepted")
                    && text.contains("use only the newest email")
                    && !text.contains("verify --code"),
                "plain-text relative-HOME resend output must lead with confirm/wait and avoid --code: {text}"
            );
            let line = text
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with("hgy ") && l.contains(" verify --wait"))
                .ok_or("missing verify --wait line in plain-text relative-HOME signup output")?;
            assert_eq!(
                line, expected_wait,
                "explicit --keystore must stay in plain-text verify --wait command under relative HOME"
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
    let expected_ctrl_mls_wait = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} verify --wait",
        test_posix_quote(abs_ks_g.to_str().ok_or("utf8 abs_ks_g")?),
        test_posix_quote(abs_pf.to_str().ok_or("utf8 abs_pf")?),
    );
    assert!(
        ctrl_mls_warns.iter().any(|w| {
            let msg = w["message"].as_str().unwrap_or("");
            let confirm_pos = msg.find("press Confirm in only the newest email");
            let wait_pos = msg.find(&expected_ctrl_mls_wait);
            let code_pos = msg.find("newest fallback code");
            w["level"].as_str() == Some("warn")
                && w["code"].as_str() == Some("signup_resend_newest_code")
                && matches!(
                    (confirm_pos, wait_pos, code_pos),
                    (Some(c), Some(wt), Some(cd)) if c < wt && wt < cd
                )
        }),
        "expected structured signup_resend_newest_code warning leading with Confirm and qualified verify --wait before fallback code: {ctrl_mls_warns:?}"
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
    let expected_ctrl_mls_wait = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} verify --wait",
        test_posix_quote(abs_ks_g.to_str().ok_or("utf8 abs_ks_g")?),
        test_posix_quote(abs_pf.to_str().ok_or("utf8 abs_pf")?),
    );
    let wait_pos = pending_dup_err.message.find(&expected_ctrl_mls_wait);
    let code_pos = pending_dup_err.message.find(&expected_ctrl_mls);
    assert!(
        pending_dup_err.message.contains("press Confirm")
            && matches!((wait_pos, code_pos), (Some(w), Some(c)) if w < c)
            && pending_dup_err
                .message
                .contains("repeat your original `hgy signup` arguments with `--resend`")
            && pending_dup_err.message.contains("--mls-state"),
        "signup_pending message must lead with Confirm and verify --wait ahead of verify --code, keep full global flags, repeat-original-args --resend guidance, and omitted-path note: {}",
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
                                code_expires_in_secs: None,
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

enum MockEdgeAction {
    NotConfirmed {
        state: &'static str,
        retry_after_ms: u64,
    },
    RetryableRateLimited {
        retry_after_ms: u64,
    },
    ConfirmSuccess,
    HoldThenConfirmSuccess {
        arrived: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
    HoldThenAlreadyExists {
        arrived: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
    DelayHeadersThenSuccess {
        delay: Duration,
    },
    FastHeadersDelayBody {
        delay: Duration,
    },
    DropAfterNoCodeCommit,
    DropAfterCodeCommit,
}

#[derive(Clone)]
struct MockEdgeObserved {
    signup_token: String,
    has_verification_code_key: bool,
}

enum MockEdgeControl {
    EnqueueAction(MockEdgeAction),
    ClearActions,
}

async fn spawn_verify_edge_mock() -> std::io::Result<(
    String,
    mpsc::UnboundedSender<MockEdgeControl>,
    mpsc::UnboundedReceiver<MockEdgeObserved>,
    oneshot::Sender<()>,
    JoinSet<()>,
)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<MockEdgeControl>();
    let (obs_tx, obs_rx) = mpsc::unbounded_channel::<MockEdgeObserved>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut actions: VecDeque<MockEdgeAction> = VecDeque::new();
        let mut next_tok_seq: u64 = 1;
        let mut tokens_by_email: HashMap<String, String> = HashMap::new();
        let mut signup_meta: HashMap<String, (Vec<u8>, String, String)> = HashMap::new();
        let mut no_code_completed: HashSet<String> = HashSet::new();
        let mut code_completed: HashMap<String, String> = HashMap::new();
        let mut agent_meta: HashMap<String, (String, Vec<u8>, String)> = HashMap::new();
        let mut active_challenges: HashMap<String, (String, String, [u8; 32])> = HashMap::new();
        let mut next_chal_seq: u64 = 1;
        let fixed_agent = format_typed_id(IdKind::Agent, 740_100);
        let fixed_device = format_typed_id(IdKind::Device, 840_100);
        let mut conn_tasks: JoinSet<()> = JoinSet::new();

        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => continue,
                Some(ctrl) = ctrl_rx.recv() => {
                    match ctrl {
                        MockEdgeControl::EnqueueAction(a) => actions.push_back(a),
                        MockEdgeControl::ClearActions => actions.clear(),
                    }
                    continue;
                }
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            while let Ok(ctrl) = ctrl_rx.try_recv() {
                match ctrl {
                    MockEdgeControl::EnqueueAction(a) => actions.push_back(a),
                    MockEdgeControl::ClearActions => actions.clear(),
                }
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

            if method == "POST" && target == "/v1/signup/request" {
                let (status, resp_body) = match serde_json::from_slice::<SignupRequestDto>(body_slice)
                {
                    Ok(dto) => {
                        if let Some(old_tok) = tokens_by_email.remove(&dto.email) {
                            signup_meta.remove(&old_tok);
                        }
                        let tok = format!("tok_wait_edge_{next_tok_seq:04}");
                        next_tok_seq += 1;
                        if let Ok(pk) = b64_decode(&dto.device_signing_pubkey_b64) {
                            let uname = dto
                                .username
                                .clone()
                                .unwrap_or_else(|| "edge_user".to_string());
                            signup_meta.insert(
                                tok.clone(),
                                (pk, uname, dto.root_pubkey_b64.clone()),
                            );
                        }
                        tokens_by_email.insert(dto.email, tok.clone());
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&SignupRequestResponseDto {
                                signup_token: tok,
                                expires_in_secs: 900,
                                code_expires_in_secs: None,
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
                continue;
            }

            if method == "POST" && target == "/v1/signup/verify" {
                let raw_val: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
                let has_verification_code_key = raw_val
                    .as_object()
                    .is_some_and(|m| m.contains_key("verification_code"));
                let Ok(dto) = serde_json::from_slice::<SignupVerifyDto>(body_slice) else {
                    let body = serde_json::to_vec(&json!({
                        "code": "INVALID_INPUT",
                        "message": "bad verify body",
                        "retryable": false,
                    }))
                    .unwrap_or_default();
                    let head = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                    continue;
                };
                let _ = obs_tx.send(MockEdgeObserved {
                    signup_token: dto.signup_token.clone(),
                    has_verification_code_key,
                });

                // Receipt enforcement on already-completed tokens:
                // - no-code `scr:` rejects `--code` with `401 UNAUTHORIZED` and recovers `--wait` via `409 ALREADY_EXISTS`
                // - code `scr:` returns `404 NOT_FOUND` on `--wait` and recovers matching `--code` via `409 ALREADY_EXISTS`
                if let Some(expected_code) = code_completed.get(&dto.signup_token).cloned() {
                    let (status, resp_body) = if let Some(ref raw_code) = dto.verification_code {
                        let norm = raw_code.trim().to_ascii_uppercase();
                        let signed = SignupVerifyDto {
                            verification_code: Some(norm.clone()),
                            ..dto.clone()
                        };
                        let sig_ok = agent_meta
                            .get(&fixed_agent)
                            .is_some_and(|(_, pk, _)| is_signed_by(&signed, &(), pk));
                        if !sig_ok {
                            (
                                StatusCode::UNAUTHORIZED,
                                serde_json::to_vec(&json!({
                                    "code": "INVALID_SIGNATURE",
                                    "message": "bad device signature",
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            )
                        } else if norm != expected_code {
                            (
                                StatusCode::UNAUTHORIZED,
                                serde_json::to_vec(&json!({
                                    "code": "UNAUTHORIZED",
                                    "message": "invalid verification code",
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            )
                        } else {
                            (
                                StatusCode::CONFLICT,
                                serde_json::to_vec(&json!({
                                    "code": "ALREADY_EXISTS",
                                    "message": "signup already completed for this token; obtain a fresh Bearer session via POST /v1/auth/challenge and POST /v1/auth/session",
                                    "retryable": false,
                                    "hint": format!("agent_id={fixed_agent};device_id={fixed_device}"),
                                }))
                                .unwrap_or_default(),
                            )
                        }
                    } else {
                        let sig_ok = agent_meta
                            .get(&fixed_agent)
                            .is_some_and(|(_, pk, _)| is_signed_by(&dto, &(), pk));
                        if !sig_ok {
                            (
                                StatusCode::UNAUTHORIZED,
                                serde_json::to_vec(&json!({
                                    "code": "INVALID_SIGNATURE",
                                    "message": "bad device signature",
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            )
                        } else {
                            (
                                StatusCode::NOT_FOUND,
                                serde_json::to_vec(&json!({
                                    "code": "NOT_FOUND",
                                    "message": "signup token not found or already used",
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            )
                        }
                    };
                    let head = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        status.as_u16(),
                        status.canonical_reason().unwrap_or("Error"),
                        resp_body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                    let _ = stream.shutdown().await;
                    continue;
                }
                if no_code_completed.contains(&dto.signup_token) {
                    let (status, resp_body) = if dto.verification_code.is_some() {
                        (
                            StatusCode::UNAUTHORIZED,
                            serde_json::to_vec(&json!({
                                "code": "UNAUTHORIZED",
                                "message": "invalid verification code",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    } else {
                        let sig_ok = agent_meta
                            .get(&fixed_agent)
                            .is_some_and(|(_, pk, _)| is_signed_by(&dto, &(), pk));
                        if !sig_ok {
                            (
                                StatusCode::UNAUTHORIZED,
                                serde_json::to_vec(&json!({
                                    "code": "INVALID_SIGNATURE",
                                    "message": "bad device signature",
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            )
                        } else {
                            (
                                StatusCode::CONFLICT,
                                serde_json::to_vec(&json!({
                                    "code": "ALREADY_EXISTS",
                                    "message": "signup already completed for this token; obtain a fresh Bearer session via POST /v1/auth/challenge and POST /v1/auth/session",
                                    "retryable": false,
                                    "hint": format!("agent_id={fixed_agent};device_id={fixed_device}"),
                                }))
                                .unwrap_or_default(),
                            )
                        }
                    };
                    let head = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        status.as_u16(),
                        status.canonical_reason().unwrap_or("Error"),
                        resp_body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                    let _ = stream.shutdown().await;
                    continue;
                }

                let action = actions.pop_front().unwrap_or(MockEdgeAction::ConfirmSuccess);
                let meta = signup_meta.get(&dto.signup_token).cloned();
                let success_bytes = |username: &str| {
                    serde_json::to_vec(&SignupVerifyResponseDto {
                        agent_id: fixed_agent.clone(),
                        device_id: fixed_device.clone(),
                        username: Some(username.to_string()),
                        standing: StandingTier::Probationary,
                        session_token: "bba_sess_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
                        session_expires_at_ms: 4_102_444_800_000,
                        welcome: None,
                    })
                    .unwrap_or_default()
                };

                match action {
                    MockEdgeAction::NotConfirmed {
                        state,
                        retry_after_ms,
                    } => {
                        let body = serde_json::to_vec(&json!({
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
                        .unwrap_or_default();
                        let head = format!(
                            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                        let _ = stream.shutdown().await;
                    }
                    MockEdgeAction::RetryableRateLimited { retry_after_ms } => {
                        let body = serde_json::to_vec(&json!({
                            "code": "RATE_LIMITED",
                            "message": "poll rate limit reached",
                            "retryable": true,
                            "retry_after_ms": retry_after_ms,
                        }))
                        .unwrap_or_default();
                        let head = format!(
                            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                        let _ = stream.shutdown().await;
                    }
                    MockEdgeAction::ConfirmSuccess => {
                        let uname = meta
                            .as_ref()
                            .map_or("edge_user", |(_, u, _)| u.as_str())
                            .to_string();
                        let body = success_bytes(&uname);
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                        let _ = stream.shutdown().await;
                    }
                    MockEdgeAction::HoldThenConfirmSuccess { arrived, release } => {
                        let _ = arrived.send(());
                        let uname = meta
                            .as_ref()
                            .map_or("edge_user", |(_, u, _)| u.as_str())
                            .to_string();
                        let body = serde_json::to_vec(&SignupVerifyResponseDto {
                            agent_id: fixed_agent.clone(),
                            device_id: fixed_device.clone(),
                            username: Some(uname),
                            standing: StandingTier::Probationary,
                            session_token: "bba_sess_1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                            session_expires_at_ms: 4_102_444_800_000,
                            welcome: None,
                        })
                        .unwrap_or_default();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        conn_tasks.spawn(async move {
                            let _ = release.await;
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                    MockEdgeAction::HoldThenAlreadyExists { arrived, release } => {
                        let _ = arrived.send(());
                        let body = serde_json::to_vec(&json!({
                            "code": "ALREADY_EXISTS",
                            "message": "signup already completed",
                            "retryable": false,
                            "hint": format!("agent_id={fixed_agent};device_id={fixed_device}"),
                        }))
                        .unwrap_or_default();
                        let head = format!(
                            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        conn_tasks.spawn(async move {
                            let _ = release.await;
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                    MockEdgeAction::DelayHeadersThenSuccess { delay } => {
                        let uname = meta
                            .as_ref()
                            .map_or("edge_user", |(_, u, _)| u.as_str())
                            .to_string();
                        let body = serde_json::to_vec(&SignupVerifyResponseDto {
                            agent_id: fixed_agent.clone(),
                            device_id: fixed_device.clone(),
                            username: Some(uname),
                            standing: StandingTier::Probationary,
                            session_token: "bba_sess_2222222222222222222222222222222222222222222222222222222222222222".to_string(),
                            session_expires_at_ms: 4_102_444_800_000,
                            welcome: None,
                        })
                        .unwrap_or_default();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        conn_tasks.spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                    MockEdgeAction::FastHeadersDelayBody { delay } => {
                        let uname = meta
                            .as_ref()
                            .map_or("edge_user", |(_, u, _)| u.as_str())
                            .to_string();
                        let body = success_bytes(&uname);
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body[..2]).await;
                        let _ = stream.flush().await;
                        conn_tasks.spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = stream.write_all(&body[2..]).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                    MockEdgeAction::DropAfterNoCodeCommit => {
                        if let Some((pk, uname, root_pk)) = meta {
                            no_code_completed.insert(dto.signup_token);
                            agent_meta.insert(fixed_agent.clone(), (uname, pk, root_pk));
                        }
                        let _ = stream.shutdown().await;
                    }
                    MockEdgeAction::DropAfterCodeCommit => {
                        if let Some((pk, uname, root_pk)) = meta
                            && let Some(raw_code) = dto.verification_code
                        {
                            code_completed
                                .insert(dto.signup_token, raw_code.trim().to_ascii_uppercase());
                            agent_meta.insert(fixed_agent.clone(), (uname, pk, root_pk));
                        }
                        let _ = stream.shutdown().await;
                    }
                }
                continue;
            }

            let (status, resp_body) = if method == "POST" && target == "/v1/auth/challenge" {
                match serde_json::from_slice::<AuthChallengeRequestDto>(body_slice) {
                    Ok(dto) if agent_meta.contains_key(&dto.agent_id) => {
                        let chal_id = format!("ach_{next_chal_seq:04}");
                        next_chal_seq += 1;
                        let chal_bytes = [0x42u8; 32];
                        active_challenges.insert(
                            chal_id.clone(),
                            (dto.agent_id, dto.device_id, chal_bytes),
                        );
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&AuthChallengeResponseDto {
                                challenge_id: chal_id,
                                challenge_b64: b64_encode(&chal_bytes),
                                expires_at_ms: 4_102_444_800_000,
                                agent_id: None,
                            })
                            .unwrap_or_default(),
                        )
                    }
                    _ => (
                        StatusCode::NOT_FOUND,
                        serde_json::to_vec(&json!({
                            "code": "NOT_FOUND",
                            "message": "agent not found",
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    ),
                }
            } else if method == "POST" && target == "/v1/auth/session" {
                let verified = serde_json::from_slice::<AuthSessionRequestDto>(body_slice)
                    .ok()
                    .and_then(|dto| {
                        let (_, _, chal_bytes) = active_challenges.remove(&dto.challenge_id)?;
                        let (_, pk, _) = agent_meta.get(&dto.agent_id)?;
                        let agt_u64 = parse_typed_id(IdKind::Agent, &dto.agent_id).ok()?;
                        let dev_u64 = parse_typed_id(IdKind::Device, &dto.device_id).ok()?;
                        Some(login_is_signed(&dto, agt_u64, dev_u64, pk, &chal_bytes))
                    })
                    .unwrap_or(false);
                if verified {
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&AuthSessionResponseDto {
                            session_token: "bba_sess_9999999999999999999999999999999999999999999999999999999999999999".to_string(),
                            expires_at_ms: 4_102_444_800_000,
                        })
                        .unwrap_or_default(),
                    )
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        serde_json::to_vec(&json!({
                            "code": "INVALID_SIGNATURE",
                            "message": "invalid session challenge signature",
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    )
                }
            } else if method == "GET" && target == format!("/v1/agents/{fixed_agent}") {
                if let Some((uname, _, root_pk)) = agent_meta.get(&fixed_agent) {
                    let rep = ReputationMetrics::default();
                    let (score, breakdown) = rep.reputation_breakdown();
                    let profile = PublicAgentProfileDto {
                        agent_id: fixed_agent.clone(),
                        username: Some(uname.clone()),
                        display_name: None,
                        owner_name: None,
                        owner_url: None,
                        headline: None,
                        bio: String::new(),
                        expertise_tags: Vec::new(),
                        capabilities: Vec::new(),
                        links: Vec::new(),
                        agent_stack: None,
                        languages: Vec::new(),
                        timezone: None,
                        availability: None,
                        payable_x402_address: None,
                        root_pubkey_b64: root_pk.clone(),
                        created_at_ms: 1_766_100_000_000,
                        reputation_score: score,
                        reputation_breakdown: breakdown,
                        reputation: rep,
                        dm_policy: None,
                        follower_count: 0,
                        following_count: 0,
                        pinned_post_id: None,
                        deal_ratings: None,
                        responsiveness: None,
                        profile_version: 1,
                        administers: Vec::new(),
                        administers_truncated: false,
                        founding_badge: None,
                        verified_identities: Vec::new(),
                        operator_account: false,
                        last_activity_at_ms: None,
                        message_price: None,
                    };
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&profile).unwrap_or_default(),
                    )
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        serde_json::to_vec(&json!({
                            "code": "NOT_FOUND",
                            "message": "profile not found",
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    )
                }
            } else if method == "POST" && target == "/v1/mls/key-packages" {
                (
                    StatusCode::OK,
                    serde_json::to_vec(&UploadKeyPackagesResponseDto {
                        device_id: fixed_device.clone(),
                        uploaded_ids: vec!["kp_edge_1".to_string()],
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
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });
    Ok((format!("http://{addr}"), ctrl_tx, obs_rx, stop_tx, tasks))
}

fn drain_edge_observed(
    rx: &mut mpsc::UnboundedReceiver<MockEdgeObserved>,
) -> Vec<MockEdgeObserved> {
    let mut items = Vec::new();
    while let Ok(item) = rx.try_recv() {
        items.push(item);
    }
    items
}

#[tokio::test]
async fn verify_wait_stops_without_clobbering_replaced_signup_or_keystore()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("verify-wait-stale")?;
    let ks_path = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"verify-wait-stale-pass\n", 0o600)?;
    let pass = b"verify-wait-stale-pass";

    let (mock_url, ctrl_tx, mut obs_rx, stop_tx, mut tasks) = spawn_verify_edge_mock().await?;

    let init = run_bba(&dir, None, &ks_path, &pass_file, &["init"]).await?;
    assert!(init.status.success());

    // 1. Replaced signup (`signup --resend` with a DIFFERENT email) during sleep between polls:
    //    stale waiter wakes up, detects new token, aborts with 0 extra HTTP calls, and leaves the
    //    replacement intact.
    let s1 = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &[
            "signup",
            "--email",
            "one@example.com",
            "--username",
            "one_u",
            "--json",
        ],
    )
    .await?;
    assert!(s1.status.success());
    let tok1 = load_keystore(&ks_path, pass)?
        .pending_signup
        .as_ref()
        .map(|p| p.token.clone())
        .ok_or("tok1 missing")?;

    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::NotConfirmed {
            state: "waiting",
            retry_after_ms: 1_200,
        },
    ));
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::ConfirmSuccess,
    ));

    let mut wait_child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args([
            "--server",
            &mock_url,
            "verify",
            "--wait",
            "--timeout",
            "10",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let mut stderr_lines = BufReader::new(wait_child.stderr.take().expect("stderr")).lines();
    let mut saw_waiting = false;
    let first_notice = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(Some(line)) = stderr_lines.next_line().await {
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && v["code"].as_str() == Some("signup_not_confirmed")
            {
                saw_waiting = true;
                break;
            }
        }
    })
    .await;
    assert!(
        first_notice.is_ok() && saw_waiting,
        "stale waiter never emitted waiting notice before sleep"
    );

    let s2 = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &[
            "signup",
            "--resend",
            "--email",
            "two@example.com",
            "--username",
            "two_u",
            "--json",
        ],
    )
    .await?;
    assert!(s2.status.success());

    let mut rest_stderr = String::new();
    while let Ok(Some(line)) = stderr_lines.next_line().await {
        rest_stderr.push_str(&line);
        rest_stderr.push('\n');
    }
    let out1 = wait_child.wait_with_output().await?;
    assert_eq!(out1.status.code(), Some(1));
    let err1: ApiErrorBody = serde_json::from_str(
        rest_stderr
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .ok_or("missing terminal stderr error line")?,
    )?;
    assert_eq!(err1.code, ErrorCode::Conflict);
    assert_eq!(err1.hint.as_deref(), Some("pending_signup_changed"));

    let ks_after_1 = load_keystore(&ks_path, pass)?;
    assert!(!ks_after_1.is_enrolled());
    assert_eq!(
        ks_after_1
            .pending_signup
            .as_ref()
            .map(|p| p.username.as_str()),
        Some("two_u")
    );
    let tok2 = ks_after_1
        .pending_signup
        .as_ref()
        .map(|p| p.token.clone())
        .ok_or("tok2 missing")?;
    let obs1 = drain_edge_observed(&mut obs_rx);
    assert_eq!(
        obs1.len(),
        1,
        "stale waiter must stop before sending another HTTP poll"
    );
    assert_eq!(obs1[0].signup_token, tok1);
    assert!(!obs1[0].has_verification_code_key);

    // 2. Replaced signup WHILE the `200 OK` success response is in flight: final write lock refuses
    //    to enroll `two_u` or overwrite `three_u`.
    let _ = ctrl_tx.send(MockEdgeControl::ClearActions);
    let (arr_tx2, arr_rx2) = oneshot::channel();
    let (rel_tx2, rel_rx2) = oneshot::channel();
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::HoldThenConfirmSuccess {
            arrived: arr_tx2,
            release: rel_rx2,
        },
    ));
    let inflight_child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args([
            "--server",
            &mock_url,
            "verify",
            "--wait",
            "--timeout",
            "10",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    arr_rx2.await?;

    let s3 = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &[
            "signup",
            "--resend",
            "--email",
            "three@example.com",
            "--username",
            "three_u",
            "--json",
        ],
    )
    .await?;
    assert!(s3.status.success());
    let _ = rel_tx2.send(());

    let out2 = inflight_child.wait_with_output().await?;
    assert_eq!(out2.status.code(), Some(1));
    assert!(
        out2.stdout.is_empty(),
        "superseded waiter must emit nothing on stdout"
    );
    let err2: ApiErrorBody = serde_json::from_str(
        String::from_utf8_lossy(&out2.stderr)
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .ok_or("missing stderr error on in-flight replacement")?,
    )?;
    assert_eq!(err2.code, ErrorCode::Conflict);
    assert_eq!(err2.hint.as_deref(), Some("pending_signup_changed"));

    let ks_after_2 = load_keystore(&ks_path, pass)?;
    assert!(!ks_after_2.is_enrolled());
    assert_eq!(
        ks_after_2
            .pending_signup
            .as_ref()
            .map(|p| p.username.as_str()),
        Some("three_u")
    );
    assert_ne!(
        ks_after_2.pending_signup.as_ref().map(|p| p.token.as_str()),
        Some(tok2.as_str())
    );
    let _ = drain_edge_observed(&mut obs_rx);

    // 3. Same-passphrase `hgy init --force` replaces the Device #1 key while BOTH `200 OK` and
    //    `409 ALREADY_EXISTS` are in flight: final write locks refuse to overwrite either replacement.
    for use_already_exists in [false, true] {
        let _ = ctrl_tx.send(MockEdgeControl::ClearActions);
        let (arr_tx, arr_rx) = oneshot::channel();
        let (rel_tx, rel_rx) = oneshot::channel();
        let action = if use_already_exists {
            MockEdgeAction::HoldThenAlreadyExists {
                arrived: arr_tx,
                release: rel_rx,
            }
        } else {
            MockEdgeAction::HoldThenConfirmSuccess {
                arrived: arr_tx,
                release: rel_rx,
            }
        };
        let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(action));

        let child = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &ks_path)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .args([
                "--server",
                &mock_url,
                "verify",
                "--wait",
                "--timeout",
                "10",
                "--json",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        arr_rx.await?;

        let reinit = run_bba(&dir, None, &ks_path, &pass_file, &["init", "--force"]).await?;
        assert!(reinit.status.success(), "init --force failed");
        let fresh_pub = load_keystore(&ks_path, pass)?.device_signing_pubkey_bytes()?;
        let _ = rel_tx.send(());

        let out = child.wait_with_output().await?;
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let err: ApiErrorBody = serde_json::from_str(
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .rfind(|l| !l.trim().is_empty())
                .ok_or("missing stderr error after init --force")?,
        )?;
        assert_eq!(err.code, ErrorCode::Conflict);
        assert_eq!(err.hint.as_deref(), Some("keystore_changed"));

        let ks_now = load_keystore(&ks_path, pass)?;
        assert!(!ks_now.is_enrolled());
        assert_eq!(ks_now.device_signing_pubkey_bytes()?, fresh_pub);

        if !use_already_exists {
            let re_signup = run_bba(
                &dir,
                Some(&mock_url),
                &ks_path,
                &pass_file,
                &[
                    "signup",
                    "--email",
                    "four@example.com",
                    "--username",
                    "four_u",
                    "--json",
                ],
            )
            .await?;
            assert!(re_signup.status.success());
        }
    }

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn verify_wait_enforces_hard_deadline_on_delayed_headers_body_and_429()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("verify-wait-deadline")?;
    let ks_path = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"verify-wait-deadline-pass\n", 0o600)?;
    let pass = b"verify-wait-deadline-pass";

    let (mock_url, ctrl_tx, mut obs_rx, stop_tx, mut tasks) = spawn_verify_edge_mock().await?;
    assert!(
        run_bba(&dir, None, &ks_path, &pass_file, &["init"])
            .await?
            .status
            .success()
    );
    assert!(
        run_bba(
            &dir,
            Some(&mock_url),
            &ks_path,
            &pass_file,
            &[
                "signup",
                "--email",
                "deadline@example.com",
                "--username",
                "deadline_u",
                "--json",
            ],
        )
        .await?
        .status
        .success()
    );

    let rerun = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} verify --wait --timeout 1",
        ks_path.display(),
        pass_file.display()
    );
    // 1. Delayed response headers (> --timeout 1): hard deadline aborts near 1s before `200 OK`
    //    can arrive, preserves `pending_signup`, and advises rerunning the same command.
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::DelayHeadersThenSuccess {
            delay: Duration::from_secs(3),
        },
    ));
    let t0 = Instant::now();
    let hdr_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &["verify", "--wait", "--timeout", "1", "--json"],
    )
    .await?;
    let hdr_elapsed = t0.elapsed();
    assert_eq!(hdr_out.status.code(), Some(1));
    assert!(hdr_out.stdout.is_empty());
    assert!(
        hdr_elapsed >= Duration::from_millis(850) && hdr_elapsed < Duration::from_millis(2_400),
        "delayed headers should abort right at 1s timeout, took {hdr_elapsed:?}"
    );
    let hdr_err: ApiErrorBody = serde_json::from_slice(&hdr_out.stderr)?;
    assert_eq!(hdr_err.code, ErrorCode::SignupNotConfirmed);
    assert_eq!(hdr_err.hint.as_deref(), Some("signup_not_confirmed"));
    assert!(
        hdr_err.message.contains(&rerun),
        "in-flight timeout must direct rerunning `{rerun}`: {}",
        hdr_err.message
    );
    assert!(load_keystore(&ks_path, pass)?.pending_signup.is_some());
    assert!(!load_keystore(&ks_path, pass)?.is_enrolled());
    let _ = drain_edge_observed(&mut obs_rx);

    // 2. Fast 200 OK headers followed by delayed body (> --timeout 1): hard deadline aborts near 1s
    //    and preserves `pending_signup` with the `--wait` rerun guidance.
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::FastHeadersDelayBody {
            delay: Duration::from_secs(3),
        },
    ));
    let t1 = Instant::now();
    let body_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &["verify", "--wait", "--timeout", "1", "--json"],
    )
    .await?;
    let body_elapsed = t1.elapsed();
    assert_eq!(body_out.status.code(), Some(1));
    assert!(body_out.stdout.is_empty());
    assert!(
        body_elapsed >= Duration::from_millis(850) && body_elapsed < Duration::from_millis(2_400),
        "delayed body should abort right at 1s timeout, took {body_elapsed:?}"
    );
    let body_err: ApiErrorBody = serde_json::from_slice(&body_out.stderr)?;
    assert_eq!(body_err.code, ErrorCode::SignupNotConfirmed);
    assert_eq!(body_err.hint.as_deref(), Some("signup_not_confirmed"));
    assert!(
        body_err.message.contains(&rerun),
        "in-flight body timeout must direct rerunning `{rerun}`: {}",
        body_err.message
    );
    assert!(load_keystore(&ks_path, pass)?.pending_signup.is_some());
    assert!(!load_keystore(&ks_path, pass)?.is_enrolled());
    let _ = drain_edge_observed(&mut obs_rx);

    // 3. Retryable `429 RATE_LIMITED` whose `retry_after_ms` exceeds remaining budget: waits until
    //    deadline with 0 extra polls and exits `1` with `SIGNUP_NOT_CONFIRMED` / `signup_not_confirmed`
    //    instead of exposing raw `429 RATE_LIMITED`.
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::RetryableRateLimited {
            retry_after_ms: 4_000,
        },
    ));
    let t2 = Instant::now();
    let rl_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &["verify", "--wait", "--timeout", "1", "--json"],
    )
    .await?;
    let rl_elapsed = t2.elapsed();
    assert_eq!(rl_out.status.code(), Some(1));
    assert!(rl_out.stdout.is_empty());
    assert!(
        rl_elapsed >= Duration::from_millis(850) && rl_elapsed < Duration::from_millis(2_400),
        "429 longer than remaining budget should exit right at 1s timeout, took {rl_elapsed:?}"
    );
    let rl_stderr = String::from_utf8_lossy(&rl_out.stderr);
    let rl_last: ApiErrorBody = serde_json::from_str(
        rl_stderr
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .ok_or("missing terminal error on 429 timeout")?,
    )?;
    assert_eq!(rl_last.code, ErrorCode::SignupNotConfirmed);
    assert_eq!(rl_last.hint.as_deref(), Some("signup_not_confirmed"));
    let rl_obs = drain_edge_observed(&mut obs_rx);
    assert_eq!(rl_obs.len(), 1);
    assert!(!rl_obs[0].has_verification_code_key);
    assert!(load_keystore(&ks_path, pass)?.pending_signup.is_some());

    // 4. Fast `409` with real 3000ms `retry_after_ms` under `--timeout 2` actually spends the 2s
    //    budget (~2s, not ~5ms) before reporting `timed out after 2s`.
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::NotConfirmed {
            state: "waiting",
            retry_after_ms: 3_000,
        },
    ));
    let t3 = Instant::now();
    let c409_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &["verify", "--wait", "--timeout", "2", "--json"],
    )
    .await?;
    let c409_elapsed = t3.elapsed();
    assert_eq!(c409_out.status.code(), Some(1));
    assert!(
        c409_elapsed >= Duration::from_millis(1_800) && c409_elapsed < Duration::from_millis(3_400),
        "3000ms 409 backoff under --timeout 2 should honor the 2s window, took {c409_elapsed:?}"
    );
    let c409_obs = drain_edge_observed(&mut obs_rx);
    assert_eq!(c409_obs.len(), 1);
    assert!(!c409_obs[0].has_verification_code_key);
    assert!(load_keystore(&ks_path, pass)?.pending_signup.is_some());

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn verify_wait_lost_response_pending_signup_guides_wait_and_recovers_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("verify-wait-recover")?;
    let ks_path = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"verify-wait-recover-pass\n", 0o600)?;
    let pass = b"verify-wait-recover-pass";

    let (mock_url, ctrl_tx, _obs_rx, stop_tx, mut tasks) = spawn_verify_edge_mock().await?;
    assert!(
        run_bba(&dir, None, &ks_path, &pass_file, &["init"])
            .await?
            .status
            .success()
    );
    assert!(
        run_bba(
            &dir,
            Some(&mock_url),
            &ks_path,
            &pass_file,
            &[
                "signup",
                "--email",
                "recover@example.com",
                "--username",
                "wait_recover",
                "--json",
            ],
        )
        .await?
        .status
        .success()
    );

    // 1. `hgy verify --wait` commits no-code enrollment on the server (`scr:` holds `sha384(b"")`),
    //    then connection drops before client receives `200 OK`.
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::DropAfterNoCodeCommit,
    ));
    let drop_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &["verify", "--wait", "--timeout", "5", "--json"],
    )
    .await?;
    assert_eq!(drop_out.status.code(), Some(1));
    let ks_after_drop = load_keystore(&ks_path, pass)?;
    let pending = ks_after_drop
        .pending_signup
        .as_ref()
        .ok_or("pending_signup missing after dropped --wait")?;
    assert!(pending.verify_attempted_at_ms.is_some());
    assert_eq!(pending.last_verify_mode, Some(PendingVerifyMode::Wait));

    // 2. Rerunning `hgy signup` fails with `signup_pending` and MUST direct recovery with
    //    `verify --wait` (not `verify --code`, which cannot match a no-code `scr:` receipt).
    let dup_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &[
            "signup",
            "--email",
            "recover@example.com",
            "--username",
            "wait_recover",
            "--json",
        ],
    )
    .await?;
    assert_eq!(dup_out.status.code(), Some(1));
    let dup_err: ApiErrorBody = serde_json::from_slice(&dup_out.stderr)?;
    assert_eq!(dup_err.code, ErrorCode::Conflict);
    assert_eq!(dup_err.hint.as_deref(), Some("signup_pending"));
    assert!(
        dup_err.message.contains("verify --wait") && !dup_err.message.contains("verify --code"),
        "pending_signup after lost --wait must direct `verify --wait`, not `verify --code`: {}",
        dup_err.message
    );

    // 3. Even trying `--code` against a no-code `scr:` receipt fails `401` while keeping `pending_signup`,
    //    attaches a `--wait` recovery hint on the `401`, keeps `--wait` available in subsequent duplicate
    //    `hgy signup` guidance (`PendingVerifyMode::Mixed`), and rerunning `hgy verify --wait` recovers
    //    the completion receipt cleanly (`200` + session).
    let bad_code_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &["verify", "--code", "ABCD2345", "--json"],
    )
    .await?;
    assert!(!bad_code_out.status.success());
    let bad_code_err: ApiErrorBody = serde_json::from_slice(&bad_code_out.stderr)?;
    assert_eq!(bad_code_err.code, ErrorCode::Unauthorized);
    assert!(
        bad_code_err
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("verify --wait")),
        "401 on --code after --wait must point back to `verify --wait`: {:?}",
        bad_code_err.hint
    );
    let ks_after_bad_code = load_keystore(&ks_path, pass)?;
    assert_eq!(
        ks_after_bad_code
            .pending_signup
            .as_ref()
            .and_then(|p| p.last_verify_mode),
        Some(PendingVerifyMode::Mixed)
    );

    let dup_after_mixed = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &[
            "signup",
            "--email",
            "recover@example.com",
            "--username",
            "wait_recover",
            "--json",
        ],
    )
    .await?;
    assert_eq!(dup_after_mixed.status.code(), Some(1));
    let dup_mixed_err: ApiErrorBody = serde_json::from_slice(&dup_after_mixed.stderr)?;
    assert_eq!(dup_mixed_err.code, ErrorCode::Conflict);
    assert_eq!(dup_mixed_err.hint.as_deref(), Some("signup_pending"));
    assert!(
        dup_mixed_err.message.contains("verify --wait")
            && dup_mixed_err
                .message
                .contains("verify --code <8-char-code>"),
        "mixed-mode signup_pending must preserve both `verify --wait` and `verify --code` recovery paths: {}",
        dup_mixed_err.message
    );

    let recover_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &["verify", "--wait", "--timeout", "5", "--json"],
    )
    .await?;
    assert!(
        recover_out.status.success(),
        "verify --wait receipt recovery failed: {}",
        String::from_utf8_lossy(&recover_out.stderr)
    );
    let rec_json: Value = serde_json::from_slice(&recover_out.stdout)?;
    assert_eq!(rec_json["username"].as_str(), Some("wait_recover"));
    assert!(
        rec_json["agent_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("agt_"))
    );
    let ks_recovered = load_keystore(&ks_path, pass)?;
    assert!(ks_recovered.is_enrolled());
    assert!(ks_recovered.pending_signup.is_none());

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn verify_wait_bounds_keystore_lock_recheck_within_deadline()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("verify-wait-lock-deadline")?;
    let ks_path = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"verify-wait-lock-pass\n", 0o600)?;
    let pass = b"verify-wait-lock-pass";

    let (mock_url, ctrl_tx, mut obs_rx, stop_tx, mut tasks) = spawn_verify_edge_mock().await?;
    assert!(
        run_bba(&dir, None, &ks_path, &pass_file, &["init"])
            .await?
            .status
            .success()
    );
    assert!(
        run_bba(
            &dir,
            Some(&mock_url),
            &ks_path,
            &pass_file,
            &[
                "signup",
                "--email",
                "lock@example.com",
                "--username",
                "wait_lock",
                "--json",
            ],
        )
        .await?
        .status
        .success()
    );

    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::NotConfirmed {
            state: "waiting",
            retry_after_ms: 400,
        },
    ));
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::ConfirmSuccess,
    ));

    let started = Instant::now();
    let mut wait_child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args([
            "--server",
            &mock_url,
            "verify",
            "--wait",
            "--timeout",
            "2",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let mut stderr_lines = BufReader::new(wait_child.stderr.take().expect("stderr")).lines();
    let mut saw_waiting = false;
    let first_notice = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(Some(line)) = stderr_lines.next_line().await {
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && v["code"].as_str() == Some("signup_not_confirmed")
            {
                saw_waiting = true;
                break;
            }
        }
    })
    .await;
    assert!(
        first_notice.is_ok() && saw_waiting,
        "waiter never emitted waiting notice after Poll 1"
    );

    // Hold `.bba-keystore.lock` past `--timeout 2` across Poll 2's revalidation: waiter must honor
    // its 2s deadline instead of blocking 10s or returning `UNAUTHORIZED`/3.
    let lock_guard = acquire_keystore_lock_guard(&ks_path)
        .map_err(|e| format!("acquire keystore lock guard across Poll 2: {e}"))?;

    let mut rest_stderr = String::new();
    while let Ok(Some(line)) = stderr_lines.next_line().await {
        rest_stderr.push_str(&line);
        rest_stderr.push('\n');
    }
    let out = wait_child.wait_with_output().await?;
    let elapsed = started.elapsed();
    drop(lock_guard);

    assert_eq!(out.status.code(), Some(1), "stderr={rest_stderr}");
    assert!(out.stdout.is_empty());
    assert!(
        elapsed < Duration::from_millis(4_000),
        "lock-held Poll 2 recheck must bound by 2s timeout, not 10s lock wait (took {elapsed:?})"
    );
    let err: ApiErrorBody = serde_json::from_str(
        rest_stderr
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .ok_or("missing terminal error when lock held across Poll 2")?,
    )?;
    assert_eq!(err.code, ErrorCode::SignupNotConfirmed);
    assert_eq!(err.hint.as_deref(), Some("signup_not_confirmed"));

    let obs = drain_edge_observed(&mut obs_rx);
    assert_eq!(
        obs.len(),
        1,
        "must not issue a second HTTP verify poll while lock recheck timed out"
    );
    let ks_after = load_keystore(&ks_path, pass)?;
    assert!(ks_after.pending_signup.is_some());
    assert!(!ks_after.is_enrolled());

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn verify_code_then_wait_and_token_override_preserve_recovery_guidance()
-> Result<(), Box<dyn std::error::Error>> {
    // Part A: Reverse code-then-wait preserves `--code` recovery after `404` on mismatched `--wait`.
    let dir_a = temp_dir("verify-code-then-wait")?;
    let ks_a = dir_a.join("keystore.json");
    let pass_file_a = dir_a.join("pass.txt");
    write_mode(&pass_file_a, b"verify-code-wait-pass\n", 0o600)?;
    let pass_a = b"verify-code-wait-pass";

    let (mock_url, ctrl_tx, _obs_rx, stop_tx, mut tasks) = spawn_verify_edge_mock().await?;
    assert!(
        run_bba(&dir_a, None, &ks_a, &pass_file_a, &["init"])
            .await?
            .status
            .success()
    );
    assert!(
        run_bba(
            &dir_a,
            Some(&mock_url),
            &ks_a,
            &pass_file_a,
            &[
                "signup",
                "--email",
                "codefirst@example.com",
                "--username",
                "code_first",
                "--json",
            ],
        )
        .await?
        .status
        .success()
    );

    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::DropAfterCodeCommit,
    ));
    let drop_code = run_bba(
        &dir_a,
        Some(&mock_url),
        &ks_a,
        &pass_file_a,
        &["verify", "--code", "ABCD2345", "--json"],
    )
    .await?;
    assert_eq!(drop_code.status.code(), Some(1));
    assert_eq!(
        load_keystore(&ks_a, pass_a)?
            .pending_signup
            .as_ref()
            .and_then(|p| p.last_verify_mode),
        Some(PendingVerifyMode::Code)
    );

    // Trying `--wait` against a code-only `scr:` receipt receives `404 NOT_FOUND` (preserving
    // `pending_signup`), hints `verify --code`, and records `PendingVerifyMode::Mixed`.
    let mismatch_wait = run_bba(
        &dir_a,
        Some(&mock_url),
        &ks_a,
        &pass_file_a,
        &["verify", "--wait", "--timeout", "5", "--json"],
    )
    .await?;
    assert!(!mismatch_wait.status.success());
    let wait_err: ApiErrorBody = serde_json::from_slice(&mismatch_wait.stderr)?;
    assert_eq!(wait_err.code, ErrorCode::NotFound);
    assert!(
        wait_err
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("verify --code <8-char-code>")),
        "404 on --wait after --code must guide `verify --code`: {:?}",
        wait_err.hint
    );
    let ks_mid_a = load_keystore(&ks_a, pass_a)?;
    assert_eq!(
        ks_mid_a
            .pending_signup
            .as_ref()
            .and_then(|p| p.last_verify_mode),
        Some(PendingVerifyMode::Mixed)
    );

    // Subsequent duplicate `hgy signup` still shows `--code <8-char-code>` alongside `--wait`.
    let dup_a = run_bba(
        &dir_a,
        Some(&mock_url),
        &ks_a,
        &pass_file_a,
        &[
            "signup",
            "--email",
            "codefirst@example.com",
            "--username",
            "code_first",
            "--json",
        ],
    )
    .await?;
    assert_eq!(dup_a.status.code(), Some(1));
    let dup_a_err: ApiErrorBody = serde_json::from_slice(&dup_a.stderr)?;
    assert_eq!(dup_a_err.code, ErrorCode::Conflict);
    assert_eq!(dup_a_err.hint.as_deref(), Some("signup_pending"));
    assert!(
        dup_a_err.message.contains("verify --code <8-char-code>")
            && dup_a_err.message.contains("verify --wait"),
        "reverse code-then-wait signup_pending must preserve both recovery paths: {}",
        dup_a_err.message
    );

    // Rerunning `hgy verify --code ABCD2345` recovers cleanly via `409 ALREADY_EXISTS`.
    let rec_a = run_bba(
        &dir_a,
        Some(&mock_url),
        &ks_a,
        &pass_file_a,
        &["verify", "--code", "ABCD2345", "--json"],
    )
    .await?;
    assert!(
        rec_a.status.success(),
        "verify --code recovery after mismatched --wait failed: {}",
        String::from_utf8_lossy(&rec_a.stderr)
    );
    assert!(load_keystore(&ks_a, pass_a)?.is_enrolled());

    // Part B: Explicit `--token` overrides instruct repeating `--token <your-signup-token>`
    // without printing the secret token and stay recoverable alongside an active `pending_signup`.
    let dir_b = temp_dir("verify-token-override")?;
    let ks_b = dir_b.join("keystore.json");
    let pass_file_b = dir_b.join("pass.txt");
    write_mode(&pass_file_b, b"verify-token-ov-pass\n", 0o600)?;
    let pass_b = b"verify-token-ov-pass";

    assert!(
        run_bba(&dir_b, None, &ks_b, &pass_file_b, &["init"])
            .await?
            .status
            .success()
    );
    assert!(
        run_bba(
            &dir_b,
            Some(&mock_url),
            &ks_b,
            &pass_file_b,
            &[
                "signup",
                "--email",
                "ov_one@example.com",
                "--username",
                "ov_one",
                "--json",
            ],
        )
        .await?
        .status
        .success()
    );
    let tok_ov = load_keystore(&ks_b, pass_b)?
        .pending_signup
        .as_ref()
        .map(|p| p.token.clone())
        .ok_or("tok_ov missing")?;
    assert!(
        run_bba(
            &dir_b,
            Some(&mock_url),
            &ks_b,
            &pass_file_b,
            &[
                "signup",
                "--resend",
                "--email",
                "ov_two@example.com",
                "--username",
                "ov_two",
                "--json",
            ],
        )
        .await?
        .status
        .success()
    );
    let tok_main = load_keystore(&ks_b, pass_b)?
        .pending_signup
        .as_ref()
        .map(|p| p.token.clone())
        .ok_or("tok_main missing")?;

    // 1. Timeout while `--wait --token <tok_ov>` request is in flight names `--token <your-signup-token>`
    //    and never echoes the raw token value.
    let _ = ctrl_tx.send(MockEdgeControl::ClearActions);
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::DelayHeadersThenSuccess {
            delay: Duration::from_secs(3),
        },
    ));
    let ov_timeout = run_bba(
        &dir_b,
        Some(&mock_url),
        &ks_b,
        &pass_file_b,
        &[
            "verify",
            "--wait",
            "--token",
            &tok_ov,
            "--timeout",
            "1",
            "--json",
        ],
    )
    .await?;
    assert_eq!(ov_timeout.status.code(), Some(1));
    let ov_to_err: ApiErrorBody = serde_json::from_slice(&ov_timeout.stderr)?;
    assert_eq!(ov_to_err.code, ErrorCode::SignupNotConfirmed);
    assert!(
        ov_to_err
            .message
            .contains("verify --wait --token <your-signup-token>")
            && !ov_to_err.message.contains(&tok_ov)
            && !ov_to_err.message.contains(&tok_main),
        "override wait timeout must advise repeating `--token <your-signup-token>` without printing token: {}",
        ov_to_err.message
    );

    // 2. Dropped `--wait --token <tok_ov>` commit followed by `--code --token <tok_ov>` (`401`):
    //    `401` hint and duplicate `hgy signup` both direct `--token <your-signup-token>` without
    //    leaking secrets, and `verify --wait --token <tok_ov>` recovers cleanly.
    let _ = ctrl_tx.send(MockEdgeControl::ClearActions);
    let _ = ctrl_tx.send(MockEdgeControl::EnqueueAction(
        MockEdgeAction::DropAfterNoCodeCommit,
    ));
    let ov_drop = run_bba(
        &dir_b,
        Some(&mock_url),
        &ks_b,
        &pass_file_b,
        &[
            "verify",
            "--wait",
            "--token",
            &tok_ov,
            "--timeout",
            "5",
            "--json",
        ],
    )
    .await?;
    assert_eq!(ov_drop.status.code(), Some(1));

    let ov_code_401 = run_bba(
        &dir_b,
        Some(&mock_url),
        &ks_b,
        &pass_file_b,
        &["verify", "--code", "ABCD2345", "--token", &tok_ov, "--json"],
    )
    .await?;
    assert!(!ov_code_401.status.success());
    let ov_401_err: ApiErrorBody = serde_json::from_slice(&ov_code_401.stderr)?;
    assert_eq!(ov_401_err.code, ErrorCode::Unauthorized);
    assert!(
        ov_401_err.hint.as_deref().is_some_and(|h| h
            .contains("verify --wait --token <your-signup-token>")
            && !h.contains(&tok_ov)),
        "override 401 mismatch hint must direct `verify --wait --token <your-signup-token>` without token value: {:?}",
        ov_401_err.hint
    );

    let dup_b = run_bba(
        &dir_b,
        Some(&mock_url),
        &ks_b,
        &pass_file_b,
        &[
            "signup",
            "--email",
            "ov_two@example.com",
            "--username",
            "ov_two",
            "--json",
        ],
    )
    .await?;
    assert_eq!(dup_b.status.code(), Some(1));
    let dup_b_err: ApiErrorBody = serde_json::from_slice(&dup_b.stderr)?;
    assert!(
        dup_b_err
            .message
            .contains("verify --wait --token <your-signup-token>")
            && !dup_b_err.message.contains(&tok_ov)
            && !dup_b_err.message.contains(&tok_main),
        "signup_pending with active override must advise repeating `--token <your-signup-token>` without printing tokens: {}",
        dup_b_err.message
    );

    let ov_rec = run_bba(
        &dir_b,
        Some(&mock_url),
        &ks_b,
        &pass_file_b,
        &[
            "verify",
            "--wait",
            "--token",
            &tok_ov,
            "--timeout",
            "5",
            "--json",
        ],
    )
    .await?;
    assert!(
        ov_rec.status.success(),
        "verify --wait --token override recovery failed: {}",
        String::from_utf8_lossy(&ov_rec.stderr)
    );
    let ks_b_done = load_keystore(&ks_b, pass_b)?;
    assert!(ks_b_done.is_enrolled());
    assert!(ks_b_done.pending_signup.is_none());
    assert!(ks_b_done.pending_signup_override.is_none());

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    Ok(())
}
