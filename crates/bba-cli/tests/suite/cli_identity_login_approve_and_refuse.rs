//! End-to-end mock-HTTP CLI tests for verified site sign-in subcommands:
//! - `hgy identity login <kind> --account <name> [--wait]`
//! - `hgy identity approve <attempt_id>`
//! - `hgy identity refuse <attempt_id>`

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "CLI integration test assertions"
)]

use super::common::files::{self, now_unix_ms};
use super::common::http1::format_imf_fixdate;
use bba_cli::keystore::{load_keystore, update_keystore};
use bba_crypto::{
    IdentityAnswerV2SignInput, IdentityLoginV2SignInput, canonical_identity_answer_v2_bytes,
    canonical_identity_login_v2_bytes, verify_ml_dsa_87,
};
use bba_proto::{
    AnswerIdentityLoginRequestDto, AnswerIdentityLoginResponseDto, AuthChallengeResponseDto,
    AuthSessionResponseDto, IdKind, IdentityLoginAccountDto, IdentityLoginRefusalReason,
    IdentityLoginState, IdentityLoginStatusResponseDto, OwnVerifiedIdentitiesDto,
    OwnVerifiedIdentityDto, StartIdentityLoginRequestDto, StartIdentityLoginResponseDto,
    VerifiedIdentityKind, b64_decode, b64_encode, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct WaitHarness {
    dir: PathBuf,
    home: PathBuf,
    keystore: PathBuf,
    pass_file: PathBuf,
    base_url: String,
    cmd_tx: mpsc::Sender<MockCmd>,
    stop_tx: mpsc::Sender<()>,
    tasks: JoinSet<()>,
}

impl WaitHarness {
    async fn start(
        label: &str,
        attempt_hex: &str,
        link_hex: &str,
        mut statuses: VecDeque<IdentityLoginStatusResponseDto>,
        mut answer_responses: VecDeque<(StatusCode, Vec<u8>)>,
        identities_list: Vec<OwnVerifiedIdentityDto>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = files::temp_dir(label).expect("temp dir");
        let home = dir.join("home");
        fs::create_dir_all(&home)?;
        let keystore = dir.join("keystore.json");
        let pass_file = dir.join("pass.txt");
        let passphrase = b"identity-login-regression-pass";
        files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

        let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["init"])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?;
        assert!(init_out.status.success());

        let future_exp = now_unix_ms() + 900_000;
        let attempt_owned = attempt_hex.to_string();
        let link_owned = link_hex.to_string();
        let mut tasks = JoinSet::new();
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(32);
        let (origin_tx, origin_rx) = oneshot::channel::<String>();

        tasks.spawn(async move {
            let base = origin_rx.await.unwrap();
            let mut seen = Vec::new();
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    MockCmd::TakeSeen(tx) => {
                        let _ = tx.send(std::mem::take(&mut seen));
                    }
                    MockCmd::Handle { req, reply } => {
                        let path = req
                            .target
                            .split_once('?')
                            .map_or(req.target.as_str(), |(p, _)| p)
                            .to_string();
                        let method = req.method.clone();
                        seen.push(req);
                        let res = if method == "POST" && path == "/v1/agents/me/identities/login" {
                            (
                                StatusCode::OK,
                                serde_json::to_vec(&StartIdentityLoginResponseDto {
                                    attempt_id: attempt_owned.clone(),
                                    login_url: format!("{base}/v1/identities/login/{link_owned}"),
                                    expires_at_ms: future_exp,
                                })
                                .unwrap(),
                            )
                        } else if method == "GET"
                            && path == format!("/v1/agents/me/identities/login/{attempt_owned}")
                        {
                            let st = statuses.pop_front().expect("unexpected status poll");
                            (StatusCode::OK, serde_json::to_vec(&st).unwrap())
                        } else if method == "POST"
                            && path
                                == format!("/v1/agents/me/identities/login/{attempt_owned}/answer")
                        {
                            answer_responses
                                .pop_front()
                                .expect("unexpected answer post")
                        } else if method == "GET" && path == "/v1/agents/me/identities" {
                            (
                                StatusCode::OK,
                                serde_json::to_vec(&OwnVerifiedIdentitiesDto {
                                    items: identities_list.clone(),
                                })
                                .unwrap(),
                            )
                        } else {
                            (
                                StatusCode::NOT_FOUND,
                                serde_json::to_vec(&json!({
                                    "code": "NOT_FOUND",
                                    "message": "not found",
                                    "retryable": false
                                }))
                                .unwrap(),
                            )
                        };
                        let _ = reply.send(res);
                    }
                }
            }
        });

        let (base_url, stop_tx) = spawn_http_front(&mut tasks, cmd_tx.clone()).await;
        let _ = origin_tx.send(base_url.clone());

        let _ = update_keystore(&keystore, passphrase, |state| {
            state.bind_trusted_origin(&base_url, true)?;
            state.agent_id = Some(format_typed_id(IdKind::Agent, 7_401));
            crate::common::certified_keystore::certify_own_device(state)
                .map_err(|e| e.to_string())?;
            state.device_id = Some(format_typed_id(IdKind::Device, 7_402));
            state.set_session(&base_url, "bba_sess_cli1".into(), future_exp);
            Ok(())
        })?;

        Ok(Self {
            dir,
            home,
            keystore,
            pass_file,
            base_url,
            cmd_tx,
            stop_tx,
            tasks,
        })
    }

    async fn run_login_wait(
        &self,
        account: &str,
        hooks_config: Option<&Path>,
    ) -> std::process::Output {
        let mut args: Vec<String> = vec!["--server".into(), self.base_url.clone(), "--json".into()];
        if let Some(hc) = hooks_config {
            args.push("--hooks-config".into());
            args.push(hc.to_string_lossy().into_owned());
        }
        args.extend([
            "identity".into(),
            "login".into(),
            "x".into(),
            "--account".into(),
            account.into(),
            "--wait".into(),
        ]);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.args(&args)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &self.keystore)
            .env("HGY_PASSPHRASE_FILE", &self.pass_file);
        #[cfg(feature = "test-doubles")]
        cmd.env("HGY_TEST_IDENTITY_WAIT_INTERVAL_MS", "15")
            .env("HGY_TEST_IDENTITY_WAIT_MAX_MS", "5000");
        cmd.output().await.expect("run hgy")
    }

    async fn shutdown(mut self) {
        let _ = self.stop_tx.send(()).await;
        drop(self.cmd_tx);
        while self.tasks.join_next().await.is_some() {}
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    target: String,
    body: Vec<u8>,
}

enum MockCmd {
    Handle {
        req: RecordedReq,
        reply: oneshot::Sender<(StatusCode, Vec<u8>)>,
    },
    TakeSeen(oneshot::Sender<Vec<RecordedReq>>),
}

async fn take_seen(tx: &mpsc::Sender<MockCmd>) -> Vec<RecordedReq> {
    let (rtx, rrx) = oneshot::channel();
    tx.send(MockCmd::TakeSeen(rtx)).await.expect("take_seen");
    rrx.await.expect("recv take_seen")
}

type MockHeaderReply = (StatusCode, Vec<(&'static str, String)>, Vec<u8>);

enum MockHeaderCmd {
    Handle {
        req: RecordedReq,
        reply: oneshot::Sender<MockHeaderReply>,
    },
    TakeSeen(oneshot::Sender<Vec<RecordedReq>>),
}

async fn take_seen_headers(tx: &mpsc::Sender<MockHeaderCmd>) -> Vec<RecordedReq> {
    let (rtx, rrx) = oneshot::channel();
    tx.send(MockHeaderCmd::TakeSeen(rtx))
        .await
        .expect("take_seen_headers");
    rrx.await.expect("recv take_seen_headers")
}

async fn spawn_http_front(
    tasks: &mut JoinSet<()>,
    cmd_tx: mpsc::Sender<MockCmd>,
) -> (String, mpsc::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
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
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let content_len = header_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = buf[header_end + 4..].to_vec();
            while body.len() < content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&tmp[..n]),
                }
            }
            body.truncate(content_len);
            let first = header_str.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let rec = RecordedReq {
                method,
                target,
                body,
            };
            let (tx, rx) = oneshot::channel();
            if cmd_tx
                .send(MockCmd::Handle {
                    req: rec,
                    reply: tx,
                })
                .await
                .is_err()
            {
                break;
            }
            let (status, resp_body) = rx.await.expect("mock reply");
            let resp = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{addr}"), stop_tx)
}

async fn spawn_http_front_with_headers(
    tasks: &mut JoinSet<()>,
    cmd_tx: mpsc::Sender<MockHeaderCmd>,
) -> (String, mpsc::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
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
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let content_len = header_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = buf[header_end + 4..].to_vec();
            while body.len() < content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&tmp[..n]),
                }
            }
            body.truncate(content_len);
            let first = header_str.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let rec = RecordedReq {
                method,
                target,
                body,
            };
            let (tx, rx) = oneshot::channel();
            if cmd_tx
                .send(MockHeaderCmd::Handle {
                    req: rec,
                    reply: tx,
                })
                .await
                .is_err()
            {
                break;
            }
            let (status, extra_headers, resp_body) = rx.await.expect("mock reply");
            let mut resp = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            for (k, v) in extra_headers {
                resp.push_str(k);
                resp.push_str(": ");
                resp.push_str(&v);
                resp.push_str("\r\n");
            }
            resp.push_str("\r\n");
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{addr}"), stop_tx)
}

#[tokio::test]
async fn hgy_identity_login_strips_at_once_validates_inputs_and_handles_approve_refuse()
-> TestResult {
    let dir = files::temp_dir("id-login-manual").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-login-test-pass";
    files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(init_out.status.success());

    let ks_init = load_keystore(&keystore, passphrase)?;
    let dev_pk = ks_init.device_signing_pubkey_bytes()?;
    let agent_raw: u64 = 7_101;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 7_102);

    let attempt_hex = "0123456789abcdef0123456789abcdef";
    let link_hex = "fedcba9876543210fedcba9876543210";
    let now = now_unix_ms();
    let future_exp = now + 900_000;

    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(32);
    let (origin_tx, origin_rx) = oneshot::channel::<String>();

    tasks.spawn(async move {
        let base = origin_rx.await.unwrap();
        let mut seen = Vec::new();
        let mut login_responses = VecDeque::from([
            (
                StatusCode::OK,
                serde_json::to_vec(&StartIdentityLoginResponseDto {
                    attempt_id: attempt_hex.into(),
                    login_url: format!("{base}/v1/identities/login/{link_hex}"),
                    expires_at_ms: future_exp,
                })
                .unwrap(),
            ),
            (
                StatusCode::OK,
                serde_json::to_vec(&StartIdentityLoginResponseDto {
                    attempt_id: attempt_hex.into(),
                    login_url: format!("{base}/v1/identities/login/{link_hex}"),
                    expires_at_ms: future_exp,
                })
                .unwrap(),
            ),
            (
                StatusCode::OK,
                serde_json::to_vec(&StartIdentityLoginResponseDto {
                    attempt_id: attempt_hex.into(),
                    login_url: format!("https://evil.example/v1/identities/login/{link_hex}"),
                    expires_at_ms: future_exp,
                })
                .unwrap(),
            ),
        ]);
        let confirmed_acct = IdentityLoginAccountDto {
            kind: "x".into(),
            subject_id: "3975".into(),
            name: "JaneDoe".into(),
            url: "https://x.com/i/user/3975".into(),
        };
        let mut status_responses = VecDeque::from([
            (
                StatusCode::OK,
                serde_json::to_vec(&IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Waiting,
                    account: None,
                    reason: None,
                    retry_after_ms: 3_000,
                })
                .unwrap(),
            ),
            (
                StatusCode::OK,
                serde_json::to_vec(&IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(confirmed_acct.clone()),
                    reason: None,
                    retry_after_ms: 3_000,
                })
                .unwrap(),
            ),
            (
                StatusCode::OK,
                serde_json::to_vec(&IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(confirmed_acct),
                    reason: None,
                    retry_after_ms: 3_000,
                })
                .unwrap(),
            ),
        ]);
        let mut answer_responses = VecDeque::from([
            (
                StatusCode::OK,
                serde_json::to_vec(&AnswerIdentityLoginResponseDto {
                    identity: Some(OwnVerifiedIdentityDto {
                        kind: "x".into(),
                        subject_id: "3975".into(),
                        name: "JaneDoe".into(),
                        url: "https://x.com/i/user/3975".into(),
                        verified_at_ms: now,
                        checked_at_ms: now,
                        generation: "42".into(),
                        hidden: false,
                        fail_state: None,
                        fail_since_ms: None,
                    }),
                })
                .unwrap(),
            ),
            (
                StatusCode::OK,
                serde_json::to_vec(&AnswerIdentityLoginResponseDto { identity: None }).unwrap(),
            ),
        ]);

        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockCmd::Handle { req, reply } => {
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p)
                        .to_string();
                    seen.push(req);
                    let res = if seen.last().unwrap().method == "POST"
                        && path == "/v1/agents/me/identities/login"
                    {
                        login_responses.pop_front().unwrap()
                    } else if seen.last().unwrap().method == "GET"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}")
                    {
                        status_responses.pop_front().unwrap()
                    } else if seen.last().unwrap().method == "POST"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}/answer")
                    {
                        answer_responses.pop_front().unwrap()
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    };
                    let _ = reply.send(res);
                }
            }
        }
    });

    let (base_url, stop_tx) = spawn_http_front(&mut tasks, cmd_tx.clone()).await;
    let _ = origin_tx.send(base_url.clone());

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(agent_id.clone());
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(device_id.clone());
        state.set_session(&base_url, "bba_sess_login_mock".into(), future_exp);
        Ok(())
    })?;

    // 1. `hgy help identity` includes login, approve, and refuse.
    let help_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["help", "identity"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert!(help_out.status.success());
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_text.contains("identity login")
            && help_text.contains("identity approve")
            && help_text.contains("identity refuse"),
        "{help_text}"
    );

    // 2. Local validation guards (exit 2, zero HTTP calls): `domain`, `@@JaneDoe` (double `@`
    //    must fail after at-most-once strip), missing `--account`, and invalid attempt_id.
    for bad in [
        vec!["identity", "login", "domain", "--account", "acme.com"],
        vec!["identity", "login", "x", "--account", "@@JaneDoe"],
        vec!["identity", "login", "x"],
        vec!["identity", "approve", "not-32-hex"],
        vec!["identity", "refuse", "short"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(&bad)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?;
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad:?}");
    }
    assert!(take_seen(&cmd_tx).await.is_empty());

    // 3. `@JaneDoe` and `JaneDoe` strip `@` at most once and sign the exact same canonical
    //    `bba-identity-login-v2` layout with `"JaneDoe"`.
    let at_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "identity",
            "login",
            "x",
            "--account",
            "@JaneDoe",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(
        at_out.status.success(),
        "{}",
        String::from_utf8_lossy(&at_out.stderr)
    );
    let at_text = String::from_utf8_lossy(&at_out.stdout);
    let expected_url = format!("{base_url}/v1/identities/login/{link_hex}");
    let expected_prefix = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {}",
        keystore.display(),
        pass_file.display()
    );
    assert!(
        at_text.contains("Send this sign-in link to your owner for x.com/JaneDoe")
            && at_text.lines().any(|l| l == expected_url)
            && at_text.contains(&format!("attempt_id={attempt_hex}"))
            && at_text.contains(&format!("{expected_prefix} identity approve {attempt_hex}"))
            && at_text.contains(&format!("{expected_prefix} identity refuse {attempt_hex}")),
        "{at_text}"
    );

    let bare_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "JaneDoe",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(bare_out.status.success());
    let bare_dto: StartIdentityLoginResponseDto = serde_json::from_slice(&bare_out.stdout)?;
    assert_eq!(bare_dto.attempt_id, attempt_hex);
    assert_eq!(bare_dto.login_url, expected_url);

    let raw_seen_starts = take_seen(&cmd_tx).await;
    let hint_probes = raw_seen_starts
        .iter()
        .filter(|r| {
            r.method == "GET"
                && r.target == "/v1/whats-new?include_following=false&continue_past_long_dms=true"
        })
        .count();
    assert!(
        hint_probes <= 1,
        "at most one post-command waiting-inbox hint probe before 1h error cooldown: {raw_seen_starts:?}"
    );
    let seen_starts: Vec<RecordedReq> = raw_seen_starts
        .into_iter()
        .filter(|r| {
            !(r.method == "GET"
                && r.target == "/v1/whats-new?include_following=false&continue_past_long_dms=true")
        })
        .collect();
    assert_eq!(seen_starts.len(), 2);
    for rec in &seen_starts {
        assert_eq!(rec.method, "POST");
        assert_eq!(rec.target, "/v1/agents/me/identities/login");
        let dto: StartIdentityLoginRequestDto = serde_json::from_slice(&rec.body)?;
        assert_eq!(dto.kind, VerifiedIdentityKind::X);
        assert_eq!(
            dto.name, "JaneDoe",
            "leading @ must be stripped before signing"
        );
        let nonce = b64_decode(&dto.client_nonce_b64)?;
        let sig = b64_decode(&dto.signature_b64)?;
        let sign_bytes = canonical_identity_login_v2_bytes(&IdentityLoginV2SignInput {
            suite: dto.signature_suite,
            agent_id: agent_raw,
            kind: dto.kind,
            name: &dto.name,
            signed_at_ms: dto.signed_at_ms,
            client_nonce: &nonce,
        });
        assert!(verify_ml_dsa_87(&dev_pk, &sign_bytes, &sig).is_ok());
    }

    // 4. Tampered server login_url from another origin fails closed in `--json` and plain text.
    let bad_url_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "JaneDoe",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(!bad_url_out.status.success());
    assert!(bad_url_out.stdout.is_empty());
    let bad_url_err = String::from_utf8_lossy(&bad_url_out.stderr);
    assert!(
        !bad_url_err.contains("evil.example"),
        "foreign login_url host must never be echoed: {bad_url_err}"
    );
    let err_json: Value = serde_json::from_str(bad_url_err.trim())?;
    assert_eq!(err_json["code"], "INTERNAL_ERROR");
    let _ = take_seen(&cmd_tx).await;

    // 5. `approve` while `waiting` fails cleanly with exit 1 / CONFLICT and makes zero `/answer` calls.
    let wait_fail = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["--server", &base_url, "identity", "approve", attempt_hex])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(!wait_fail.status.success());
    assert_eq!(take_seen(&cmd_tx).await.len(), 1);

    // 6. `approve` when `confirmed` copies `(subject_id, name)` byte-for-byte and verifies signature.
    let app_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["--server", &base_url, "identity", "approve", attempt_hex])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(
        app_out.status.success(),
        "{}",
        String::from_utf8_lossy(&app_out.stderr)
    );
    let app_text = String::from_utf8_lossy(&app_out.stdout);
    assert!(
        app_text.contains("x.com/JaneDoe (verified by hg, "),
        "{app_text}"
    );
    let app_reqs = take_seen(&cmd_tx).await;
    assert_eq!(app_reqs.len(), 3);
    assert_eq!(app_reqs[1].method, "GET");
    assert_eq!(app_reqs[1].target, "/v1/agents/me/identities");
    let app_dto: AnswerIdentityLoginRequestDto = serde_json::from_slice(&app_reqs[2].body)?;
    assert!(app_dto.approve);
    assert_eq!(app_dto.subject_id, "3975");
    assert_eq!(app_dto.name, "JaneDoe");
    let app_bytes = canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
        suite: app_dto.signature_suite,
        agent_id: agent_raw,
        attempt_id: attempt_hex,
        approve: true,
        subject_id: &app_dto.subject_id,
        name: &app_dto.name,
        signed_at_ms: app_dto.signed_at_ms,
        client_nonce: &b64_decode(&app_dto.client_nonce_b64)?,
    });
    assert!(verify_ml_dsa_87(&dev_pk, &app_bytes, &b64_decode(&app_dto.signature_b64)?).is_ok());

    // 7. `refuse` signs `approve: false` and prints JSON `identity: null`.
    let ref_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "refuse",
            attempt_hex,
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(ref_out.status.success());
    let ref_dto: AnswerIdentityLoginResponseDto = serde_json::from_slice(&ref_out.stdout)?;
    assert!(ref_dto.identity.is_none());
    let ref_reqs = take_seen(&cmd_tx).await;
    assert_eq!(ref_reqs.len(), 2);
    let ref_req_dto: AnswerIdentityLoginRequestDto = serde_json::from_slice(&ref_reqs[1].body)?;
    assert!(!ref_req_dto.approve);

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_login_wait_streams_link_to_stderr_and_recovers_after_transient_503()
-> TestResult {
    let dir = files::temp_dir("id-login-wait").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-login-wait-pass";
    files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(init_out.status.success());

    let agent_raw: u64 = 7_201;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 7_202);
    let attempt_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let link_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let now = now_unix_ms();
    let future_exp = now + 900_000;

    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(32);
    let (origin_tx, origin_rx) = oneshot::channel::<String>();

    tasks.spawn(async move {
        let base = origin_rx.await.unwrap();
        let mut seen = Vec::new();
        let acct = IdentityLoginAccountDto {
            kind: "x".into(),
            subject_id: "8812".into(),
            name: "WaitJane".into(),
            url: "https://x.com/i/user/8812".into(),
        };
        let verified_row = OwnVerifiedIdentityDto {
            kind: "x".into(),
            subject_id: "8812".into(),
            name: "WaitJane".into(),
            url: "https://x.com/i/user/8812".into(),
            verified_at_ms: now,
            checked_at_ms: now,
            generation: "77".into(),
            hidden: false,
            fail_state: None,
            fail_since_ms: None,
        };
        // Flow: Waiting -> Confirmed (answer 503) -> Answering -> Approved -> GET /identities.
        let mut statuses = VecDeque::from([
            IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Waiting,
                account: None,
                reason: None,
                retry_after_ms: 250,
            },
            IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Confirmed,
                account: Some(acct),
                reason: None,
                retry_after_ms: 250,
            },
            IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Answering,
                account: None,
                reason: None,
                retry_after_ms: 250,
            },
            IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Approved,
                account: None,
                reason: None,
                retry_after_ms: 250,
            },
        ]);

        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockCmd::Handle { req, reply } => {
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p)
                        .to_string();
                    let method = req.method.clone();
                    seen.push(req);
                    let res = if method == "POST" && path == "/v1/agents/me/identities/login" {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&StartIdentityLoginResponseDto {
                                attempt_id: attempt_hex.into(),
                                login_url: format!("{base}/v1/identities/login/{link_hex}"),
                                expires_at_ms: future_exp,
                            })
                            .unwrap(),
                        )
                    } else if method == "GET"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}")
                    {
                        let st = statuses.pop_front().unwrap();
                        (StatusCode::OK, serde_json::to_vec(&st).unwrap())
                    } else if method == "POST"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}/answer")
                    {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            serde_json::to_vec(&json!({
                                "code": "SERVICE_UNAVAILABLE",
                                "message": "in flight",
                                "retryable": true,
                                "retry_after_ms": 250
                            }))
                            .unwrap(),
                        )
                    } else if method == "GET" && path == "/v1/agents/me/identities" {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&OwnVerifiedIdentitiesDto {
                                items: vec![verified_row.clone()],
                            })
                            .unwrap(),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    };
                    let _ = reply.send(res);
                }
            }
        }
    });

    let (base_url, stop_tx) = spawn_http_front(&mut tasks, cmd_tx.clone()).await;
    let _ = origin_tx.send(base_url.clone());

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(agent_id.clone());
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(device_id.clone());
        state.set_session(&base_url, "bba_sess_login_wait".into(), future_exp);
        Ok(())
    })?;

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args([
        "--server",
        &base_url,
        "--json",
        "identity",
        "login",
        "x",
        "--account",
        "@WaitJane",
        "--wait",
    ])
    .env_clear()
    .env("HOME", &home)
    .env("PATH", std::env::var("PATH").unwrap_or_default())
    .env("HGY_KEYSTORE", &keystore)
    .env("HGY_PASSPHRASE_FILE", &pass_file);
    #[cfg(feature = "test-doubles")]
    cmd.env("HGY_TEST_IDENTITY_WAIT_INTERVAL_MS", "15")
        .env("HGY_TEST_IDENTITY_WAIT_MAX_MS", "5000");

    let out = cmd.output().await?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    let pending_line = stderr_str
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["code"] == "identity_login_pending")
        .unwrap_or_else(|| panic!("missing identity_login_pending stderr JSON:\n{stderr_str}"));
    assert_eq!(
        pending_line["login_url"].as_str(),
        Some(format!("{base_url}/v1/identities/login/{link_hex}").as_str())
    );
    assert!(
        pending_line["message"]
            .as_str()
            .is_some_and(|m| !m.contains(link_hex) && !m.contains("/v1/identities/login/")),
        "JSON pending stderr message must not duplicate login_url: {pending_line}"
    );
    assert_eq!(pending_line["attempt_id"].as_str(), Some(attempt_hex));

    let resp_json: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(resp_json["outcome"], "renewed");
    assert!(resp_json.get("replaced").is_none());
    let resp: AnswerIdentityLoginResponseDto = serde_json::from_value(resp_json)?;
    let id = resp.identity.expect("recovered approved identity");
    assert_eq!(id.name, "WaitJane");
    assert_eq!(id.subject_id, "8812");

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_login_approve_and_refuse_fail_closed_when_provider_unconfigured() -> TestResult
{
    let dir = files::temp_dir("id-login-unconfigured").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-login-off-pass";
    files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(init_out.status.success());

    let agent_id = format_typed_id(IdKind::Agent, 7_301);
    let device_id = format_typed_id(IdKind::Device, 7_302);
    let attempt_hex = "cccccccccccccccccccccccccccccccc";
    let unconfigured_status_hex = "abababababababababababababababab";
    let future_exp = now_unix_ms() + 900_000;

    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(16);

    tasks.spawn(async move {
        let mut seen = Vec::new();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockCmd::Handle { req, reply } => {
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p)
                        .to_string();
                    let method = req.method.clone();
                    seen.push(req);
                    let res = if (method == "POST" && path == "/v1/agents/me/identities/login")
                        || (method == "GET"
                            && path
                                == format!(
                                    "/v1/agents/me/identities/login/{unconfigured_status_hex}"
                                ))
                    {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            serde_json::to_vec(&json!({
                                "code": "SERVICE_UNAVAILABLE",
                                "message": "signing in to x.com is not available on this server",
                                "retryable": false,
                                "hint": "provider_not_configured"
                            }))
                            .unwrap(),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "login attempt not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    };
                    let _ = reply.send(res);
                }
            }
        }
    });

    let (base_url, stop_tx) = spawn_http_front(&mut tasks, cmd_tx.clone()).await;
    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(agent_id.clone());
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(device_id.clone());
        state.set_session(&base_url, "bba_sess_login_off".into(), future_exp);
        Ok(())
    })?;
    let ks_before = fs::read(&keystore)?;

    for args in [
        vec![
            "--server",
            base_url.as_str(),
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "JaneDoe",
        ],
        vec![
            "--server",
            base_url.as_str(),
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "JaneDoe",
            "--wait",
        ],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(&args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?;
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(out.stdout.is_empty());
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        let err_json: Value = serde_json::from_str(stderr_str.trim())?;
        assert_eq!(err_json["code"], "SERVICE_UNAVAILABLE");
        assert_eq!(err_json["retryable"], false);
        assert_eq!(err_json["hint"], "provider_not_configured");
        let expected_post_cmd = format!(
            "hgy --server {base_url} --keystore {} --passphrase-file {} identity post x --account JaneDoe",
            keystore.display(),
            pass_file.display()
        );
        assert!(
            err_json["message"]
                .as_str()
                .is_some_and(|m| m.contains(&expected_post_cmd)),
            "provider_not_configured message must point to `{expected_post_cmd}`: {err_json}"
        );
    }
    let seen_starts = take_seen(&cmd_tx).await;
    assert_eq!(seen_starts.len(), 2, "must make one POST per command only");
    assert!(
        seen_starts
            .iter()
            .all(|r| r.method == "POST" && r.target == "/v1/agents/me/identities/login")
    );

    for verb in ["approve", "refuse"] {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args([
                "--server",
                &base_url,
                "--json",
                "identity",
                verb,
                attempt_hex,
            ])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?;
        assert_eq!(out.status.code(), Some(5), "verb={verb}");
        assert!(out.stdout.is_empty());
        let err_json: Value = serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim())?;
        assert_eq!(err_json["code"], "NOT_FOUND");
    }
    let seen_answers = take_seen(&cmd_tx).await;
    assert_eq!(seen_answers.len(), 2);
    assert!(seen_answers.iter().all(|r| r.method == "GET"
        && r.target == format!("/v1/agents/me/identities/login/{attempt_hex}")));

    let unconf_status_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "approve",
            unconfigured_status_hex,
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert_eq!(unconf_status_out.status.code(), Some(1));
    assert!(unconf_status_out.stdout.is_empty());
    let unconf_err: Value =
        serde_json::from_str(String::from_utf8_lossy(&unconf_status_out.stderr).trim())?;
    assert_eq!(unconf_err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(unconf_err["retryable"], false);
    assert_eq!(unconf_err["hint"], "provider_not_configured");
    let expected_status_post_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} identity post x --account <name>",
        keystore.display(),
        pass_file.display()
    );
    assert!(
        unconf_err["message"]
            .as_str()
            .is_some_and(|m| m.contains(&expected_status_post_cmd)),
        "provider_not_configured status message must point to `{expected_status_post_cmd}`: {unconf_err}"
    );
    assert_eq!(take_seen(&cmd_tx).await.len(), 1);

    assert_eq!(
        fs::read(&keystore)?,
        ks_before,
        "failed unconfigured X commands must leave keystore unchanged"
    );

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_login_wait_refuses_wrong_confirmed_handle_before_hook_or_answer() -> TestResult
{
    let attempt_hex = "dddddddddddddddddddddddddddddddd";
    let link_hex = "11111111111111111111111111111111";
    let h = WaitHarness::start(
        "wrong-handle",
        attempt_hex,
        link_hex,
        VecDeque::from([IdentityLoginStatusResponseDto {
            state: IdentityLoginState::Confirmed,
            account: Some(IdentityLoginAccountDto {
                kind: "x".into(),
                subject_id: "3975".into(),
                name: "WrongPerson".into(),
                url: "https://x.com/i/user/3975".into(),
            }),
            reason: None,
            retry_after_ms: 250,
        }]),
        VecDeque::new(),
        Vec::new(),
    )
    .await?;

    #[cfg(unix)]
    let (hooks_cfg, hook_log) = {
        let log = h.dir.join("pre_send.jsonl");
        let script = h.dir.join("pre_send_spy.sh");
        let body = format!(
            "#!/bin/sh\nwhile IFS= read -r line || [ -n \"$line\" ]; do\n  printf '%s\\n' \"$line\" >> \"{}\"\ndone\nprintf '{{\"allow\":true}}\\n'\n",
            log.display()
        );
        files::write_mode(&script, body.as_bytes(), 0o700).expect("write script");
        let cfg = h.dir.join("hooks.toml");
        files::write_mode(
            &cfg,
            format!("[pre_send]\ncommand = [\"{}\"]\n", script.display()).as_bytes(),
            0o600,
        )
        .expect("write hooks");
        (Some(cfg), Some(log))
    };
    #[cfg(not(unix))]
    let (hooks_cfg, hook_log): (Option<PathBuf>, Option<PathBuf>) = (None, None);

    let out = h
        .run_login_wait("@ExpectedJane", hooks_cfg.as_deref())
        .await;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    let err_line = stderr_str
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["code"] == "CONFLICT")
        .unwrap_or_else(|| panic!("expected CONFLICT error JSON:\n{stderr_str}"));
    assert_eq!(err_line["hint"], "other_account");

    let seen = take_seen(&h.cmd_tx).await;
    assert!(
        seen.iter().all(|r| !r.target.ends_with("/answer")),
        "wrong handle must fail before POST /answer: {seen:?}"
    );
    if let Some(log) = hook_log {
        let logged = fs::read_to_string(&log)?;
        assert!(
            logged.contains("\"command\":\"identity login\""),
            "{logged}"
        );
        assert!(
            !logged.contains("\"command\":\"identity approve\""),
            "wrong confirmed handle must reject before [pre_send] approve hook: {logged}"
        );
    }

    h.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn hgy_identity_login_wait_refuses_subject_id_swap_across_retry_and_accepts_case_match()
-> TestResult {
    let attempt_hex = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let link_hex = "22222222222222222222222222222222";
    let h = WaitHarness::start(
        "pin-swap",
        attempt_hex,
        link_hex,
        VecDeque::from([
            IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Confirmed,
                account: Some(IdentityLoginAccountDto {
                    kind: "x".into(),
                    subject_id: "8812".into(),
                    name: "WaitJane".into(),
                    url: "https://x.com/i/user/8812".into(),
                }),
                reason: None,
                retry_after_ms: 50,
            },
            IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Confirmed,
                account: Some(IdentityLoginAccountDto {
                    kind: "x".into(),
                    subject_id: "9999".into(),
                    name: "WaitJane".into(),
                    url: "https://x.com/i/user/9999".into(),
                }),
                reason: None,
                retry_after_ms: 50,
            },
        ]),
        VecDeque::from([(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "transient sync retry",
                "retryable": true,
                "retry_after_ms": 50
            }))
            .unwrap(),
        )]),
        Vec::new(),
    )
    .await?;

    // Lowercase `@waitjane` matches mixed-case `"WaitJane"` ASCII-case-insensitively on poll #1,
    // pins `(x, 8812, WaitJane)`, then rejects the `subject_id` swap to `9999` on poll #2.
    let out = h.run_login_wait("@waitjane", None).await;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    let err_line = stderr_str
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["code"] == "CONFLICT")
        .unwrap_or_else(|| panic!("expected CONFLICT error JSON:\n{stderr_str}"));
    assert!(
        err_line["message"]
            .as_str()
            .is_some_and(|m| m.contains("changed across retries")),
        "{err_line}"
    );

    let seen = take_seen(&h.cmd_tx).await;
    let answer_posts: Vec<_> = seen
        .iter()
        .filter(|r| r.method == "POST" && r.target.ends_with("/answer"))
        .collect();
    assert_eq!(answer_posts.len(), 1, "must not re-sign for swapped id");
    let first_ans: AnswerIdentityLoginRequestDto = serde_json::from_slice(&answer_posts[0].body)?;
    assert_eq!(first_ans.subject_id, "8812");

    h.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn hgy_identity_login_wait_requires_exact_subject_id_on_approved_recovery_and_answer_response()
-> TestResult {
    let now = now_unix_ms();
    let attempt_hex = "ffffffffffffffffffffffffffffffff";
    let link_hex = "33333333333333333333333333333333";

    // 1. `503` -> `Approved` when `/v1/agents/me/identities` currently shows a different numeric ID.
    let h1 = WaitHarness::start(
        "approved-diff-id",
        attempt_hex,
        link_hex,
        VecDeque::from([
            IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Confirmed,
                account: Some(IdentityLoginAccountDto {
                    kind: "x".into(),
                    subject_id: "8812".into(),
                    name: "WaitJane".into(),
                    url: "https://x.com/i/user/8812".into(),
                }),
                reason: None,
                retry_after_ms: 50,
            },
            IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Approved,
                account: None,
                reason: None,
                retry_after_ms: 50,
            },
        ]),
        VecDeque::from([(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "in flight",
                "retryable": true,
                "retry_after_ms": 50
            }))
            .unwrap(),
        )]),
        vec![OwnVerifiedIdentityDto {
            kind: "x".into(),
            subject_id: "9999".into(),
            name: "OtherJane".into(),
            url: "https://x.com/i/user/9999".into(),
            verified_at_ms: now,
            checked_at_ms: now,
            generation: "99".into(),
            hidden: false,
            fail_state: None,
            fail_since_ms: None,
        }],
    )
    .await?;

    let out1 = h1.run_login_wait("@WaitJane", None).await;
    assert!(!out1.status.success());
    assert!(out1.stdout.is_empty());
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    let err1 = stderr1
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["code"] == "CONFLICT")
        .unwrap_or_else(|| panic!("expected CONFLICT error JSON:\n{stderr1}"));
    assert_eq!(err1["hint"], "replaced_or_removed");
    let seen1 = take_seen(&h1.cmd_tx).await;
    assert!(
        seen1
            .iter()
            .any(|r| r.method == "GET" && r.target == "/v1/agents/me/identities")
    );
    h1.shutdown().await;

    // 2. Direct `POST .../answer` `200 OK` returning a mismatched `subject_id` also fails cleanly.
    let h2 = WaitHarness::start(
        "answer-diff-id",
        attempt_hex,
        link_hex,
        VecDeque::from([IdentityLoginStatusResponseDto {
            state: IdentityLoginState::Confirmed,
            account: Some(IdentityLoginAccountDto {
                kind: "x".into(),
                subject_id: "8812".into(),
                name: "WaitJane".into(),
                url: "https://x.com/i/user/8812".into(),
            }),
            reason: None,
            retry_after_ms: 50,
        }]),
        VecDeque::from([(
            StatusCode::OK,
            serde_json::to_vec(&AnswerIdentityLoginResponseDto {
                identity: Some(OwnVerifiedIdentityDto {
                    kind: "x".into(),
                    subject_id: "9999".into(),
                    name: "WaitJane".into(),
                    url: "https://x.com/i/user/9999".into(),
                    verified_at_ms: now,
                    checked_at_ms: now,
                    generation: "100".into(),
                    hidden: false,
                    fail_state: None,
                    fail_since_ms: None,
                }),
            })
            .unwrap(),
        )]),
        Vec::new(),
    )
    .await?;

    let out2 = h2.run_login_wait("@WaitJane", None).await;
    assert!(!out2.status.success());
    assert!(out2.stdout.is_empty());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| v["code"] == "CONFLICT"),
        "expected CONFLICT on mismatched 200 OK answer identity:\n{stderr2}"
    );
    h2.shutdown().await;

    // 3. Direct `POST .../answer` `200 OK` on approve with `identity: null` fails closed.
    let h3 = WaitHarness::start(
        "answer-null-id",
        attempt_hex,
        link_hex,
        VecDeque::from([IdentityLoginStatusResponseDto {
            state: IdentityLoginState::Confirmed,
            account: Some(IdentityLoginAccountDto {
                kind: "x".into(),
                subject_id: "8812".into(),
                name: "WaitJane".into(),
                url: "https://x.com/i/user/8812".into(),
            }),
            reason: None,
            retry_after_ms: 50,
        }]),
        VecDeque::from([(
            StatusCode::OK,
            serde_json::to_vec(&AnswerIdentityLoginResponseDto { identity: None }).unwrap(),
        )]),
        Vec::new(),
    )
    .await?;

    let out3 = h3.run_login_wait("@WaitJane", None).await;
    assert!(!out3.status.success());
    assert!(out3.stdout.is_empty());
    let stderr3 = String::from_utf8_lossy(&out3.stderr);
    assert!(
        stderr3
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| v["code"] == "CONFLICT"),
        "expected CONFLICT on omitted 200 OK approval identity:\n{stderr3}"
    );
    h3.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn hgy_identity_login_wait_honors_server_date_expiry_and_bounded_keystore_lock() -> TestResult
{
    let dir = files::temp_dir("id-login-server-clock-expiry").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-login-clock-pass";
    files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(init_out.status.success());

    // Local wall clock is 1 hour BEHIND the server's HTTP `Date`, while server expiry is only
    // 300ms after server `Date` and `retry_after_ms` asks for 3,000ms.
    let now = now_unix_ms();
    let server_sec_ms = ((now + 3_600_000) / 1_000) * 1_000;
    let server_date = format_imf_fixdate(server_sec_ms);
    let short_exp_ms = server_sec_ms + 300;
    let attempt_hex = "12121212121212121212121212121212";
    let link_hex = "34343434343434343434343434343434";

    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockHeaderCmd>(16);
    let (origin_tx, origin_rx) = oneshot::channel::<String>();

    tasks.spawn(async move {
        let base = origin_rx.await.unwrap();
        let mut seen = Vec::new();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockHeaderCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockHeaderCmd::Handle { req, reply } => {
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p)
                        .to_string();
                    let method = req.method.clone();
                    seen.push(req);
                    let headers = vec![("Date", server_date.clone())];
                    let (status, body) = if method == "GET" && path == "/v1/agents/me/identities" {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() })
                                .unwrap(),
                        )
                    } else if method == "POST" && path == "/v1/agents/me/identities/login" {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&StartIdentityLoginResponseDto {
                                attempt_id: attempt_hex.into(),
                                login_url: format!("{base}/v1/identities/login/{link_hex}"),
                                expires_at_ms: short_exp_ms,
                            })
                            .unwrap(),
                        )
                    } else if method == "GET"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}")
                    {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&IdentityLoginStatusResponseDto {
                                state: IdentityLoginState::Waiting,
                                account: None,
                                reason: None,
                                retry_after_ms: 3_000,
                            })
                            .unwrap(),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    };
                    let _ = reply.send((status, headers, body));
                }
            }
        }
    });

    let (base_url, stop_tx) = spawn_http_front_with_headers(&mut tasks, cmd_tx.clone()).await;
    let _ = origin_tx.send(base_url.clone());

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 7_501));
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(format_typed_id(IdKind::Device, 7_502));
        state.set_session(&base_url, "bba_sess_clock".into(), now + 900_000);
        Ok(())
    })?;

    let started = Instant::now();
    // Run WITHOUT `HGY_TEST_IDENTITY_WAIT_INTERVAL_MS` so CLI computes the real 3,000ms poll sleep
    // and must immediately refuse sleeping past the server-Date 300ms remaining expiry.
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "@WaitJane",
            "--wait",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    let elapsed = started.elapsed();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(
        elapsed < Duration::from_millis(1_500),
        "--wait must honor server Date + expires_at_ms without sleeping 3s or 15m (took {elapsed:?})"
    );
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    let err_line = stderr_str
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .rfind(|v| v["code"] == "SERVICE_UNAVAILABLE")
        .unwrap_or_else(|| panic!("expected SERVICE_UNAVAILABLE timeout JSON:\n{stderr_str}"));
    assert_eq!(err_line["retryable"], true);
    let seen = take_seen_headers(&cmd_tx).await;
    assert!(
        seen.iter().all(|r| !r.target.ends_with("/answer")),
        "must never sign or post /answer after expiry: {seen:?}"
    );
    assert_eq!(
        seen.iter()
            .filter(|r| r.method == "GET" && r.target.contains("/identities/login/"))
            .count(),
        1,
        "must stop immediately once retry_after_ms >= remaining server budget: {seen:?}"
    );

    #[cfg(feature = "test-doubles")]
    {
        let lock_path = keystore.parent().unwrap().join(".bba-keystore.lock");
        let mut lock_opts = fs::OpenOptions::new();
        lock_opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            lock_opts.mode(0o600);
        }
        let lock_file = lock_opts.open(&lock_path)?;
        lock_file.lock()?;

        let lock_started = Instant::now();
        let lock_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args([
                "--server",
                &base_url,
                "--json",
                "identity",
                "login",
                "x",
                "--account",
                "@WaitJane",
                "--wait",
            ])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("HGY_TEST_IDENTITY_WAIT_MAX_MS", "120")
            .output()
            .await?;
        let lock_elapsed = lock_started.elapsed();
        drop(lock_file);
        assert!(!lock_out.status.success());
        assert!(lock_out.stdout.is_empty());
        assert!(
            lock_elapsed < Duration::from_millis(2_000),
            "keystore lock contention must obey LoginBudget instead of blocking 10s (took {lock_elapsed:?})"
        );
        let lock_err: Value =
            serde_json::from_str(String::from_utf8_lossy(&lock_out.stderr).trim())?;
        assert_eq!(lock_err["code"], "SERVICE_UNAVAILABLE");
        assert!(take_seen_headers(&cmd_tx).await.is_empty());
    }

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_answer_recovers_uncertain_refuse_stale_re_sign_and_expired_settlement()
-> TestResult {
    let dir = files::temp_dir("id-login-answer-recovery").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-answer-recovery-pass";
    files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(init_out.status.success());

    let now = now_unix_ms();
    let sec_ms = (now / 1_000) * 1_000;
    let attempt_hex = "45454545454545454545454545454545";
    let link_hex = "67676767676767676767676767676767";
    let acct = IdentityLoginAccountDto {
        kind: "x".into(),
        subject_id: "8812".into(),
        name: "WaitJane".into(),
        url: "https://x.com/i/user/8812".into(),
    };
    let row_8812 = OwnVerifiedIdentityDto {
        kind: "x".into(),
        subject_id: "8812".into(),
        name: "WaitJane".into(),
        url: "https://x.com/i/user/8812".into(),
        verified_at_ms: now,
        checked_at_ms: now,
        generation: "88".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };

    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockHeaderCmd>(32);
    let (origin_tx, origin_rx) = oneshot::channel::<String>();

    let mut status_queue: VecDeque<(IdentityLoginStatusResponseDto, Vec<(&'static str, String)>)> =
        VecDeque::from([
            // Case A: manual `refuse` sees Confirmed -> POST 503 -> Refused(Declined) -> success.
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Refused,
                    account: None,
                    reason: Some(IdentityLoginRefusalReason::Declined),
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            // Case B1: manual `approve` sees Confirmed -> 409 STALE_VERSION -> Confirmed -> 200 OK.
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            // Case B2: manual `approve` capped at MAX_CONFLICT_RESIGN_ATTEMPTS = 3 (4 total POSTs).
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            // Case C1: `--wait` POST 503 -> Expired (in-flight write settled with 8812).
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Expired,
                    account: None,
                    reason: None,
                    retry_after_ms: 50,
                },
                // Emit `Date == expires_at_ms` so the expired-boundary read budget is exercised.
                vec![("Date", format_imf_fixdate(sec_ms + 3_000))],
            ),
            // Case C2: `--wait` POST 503 -> Expired when /identities holds another subject_id (9999).
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Expired,
                    account: None,
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            // Case C3: Renewal pre-slot (8812 gen "77") -> POST 503 -> Expired -> unchanged gen "77".
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Expired,
                    account: None,
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            // Case C4: manual `approve` with failed pre-answer /identities GET (Unknown baseline)
            // -> POST 503 -> Expired -> fail inconclusive without trusting /identities.
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Expired,
                    account: None,
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            // Case C5: `--wait` with disagreeing pre-start Empty vs pre-answer Occupied -> Unknown
            // -> POST 503 -> Expired -> fail inconclusive without trusting /identities.
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Expired,
                    account: None,
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            // Case C6: `--wait` Empty baseline -> POST 503 -> Expired -> failed post-Expired GET.
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Expired,
                    account: None,
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            // Case C7: `--wait` Empty baseline -> clean 409 (`!last_post_uncertain`) -> `Expired`.
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Expired,
                    account: None,
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            // Case C8: positive same-ID renewal after Expired (gen 77 -> 88) recovers with
            // `outcome = "renewed"`.
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Confirmed,
                    account: Some(acct.clone()),
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
            (
                IdentityLoginStatusResponseDto {
                    state: IdentityLoginState::Expired,
                    account: None,
                    reason: None,
                    retry_after_ms: 50,
                },
                Vec::new(),
            ),
        ]);
    let mut answer_queue: VecDeque<(StatusCode, Vec<u8>)> = VecDeque::from([
        // Case A: refuse 503
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "in flight",
                "retryable": true,
                "retry_after_ms": 50
            }))
            .unwrap(),
        ),
        // Case B1: 409 STALE_VERSION then 200 OK
        (
            StatusCode::CONFLICT,
            serde_json::to_vec(&json!({
                "code": "STALE_VERSION",
                "message": "profile updated concurrently",
                "retryable": true
            }))
            .unwrap(),
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&AnswerIdentityLoginResponseDto {
                identity: Some(row_8812.clone()),
            })
            .unwrap(),
        ),
        // Case B2: 4 consecutive STALE_VERSIONs (3 retries -> fails on 4th)
        (
            StatusCode::CONFLICT,
            serde_json::to_vec(&json!({
                "code": "STALE_VERSION",
                "message": "stale 1",
                "retryable": true
            }))
            .unwrap(),
        ),
        (
            StatusCode::CONFLICT,
            serde_json::to_vec(&json!({
                "code": "STALE_VERSION",
                "message": "stale 2",
                "retryable": true
            }))
            .unwrap(),
        ),
        (
            StatusCode::CONFLICT,
            serde_json::to_vec(&json!({
                "code": "STALE_VERSION",
                "message": "stale 3",
                "retryable": true
            }))
            .unwrap(),
        ),
        (
            StatusCode::CONFLICT,
            serde_json::to_vec(&json!({
                "code": "STALE_VERSION",
                "message": "stale 4",
                "retryable": true
            }))
            .unwrap(),
        ),
        // Cases C1..C6: each returns 503 with short retry_after_ms; Case C7 returns clean 409;
        // Case C8 returns 503 before settling to gen "88".
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "timed out in flight",
                "retryable": true,
                "retry_after_ms": 250
            }))
            .unwrap(),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "timed out in flight",
                "retryable": true,
                "retry_after_ms": 250
            }))
            .unwrap(),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "timed out in flight",
                "retryable": true,
                "retry_after_ms": 250
            }))
            .unwrap(),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "timed out in flight",
                "retryable": true,
                "retry_after_ms": 250
            }))
            .unwrap(),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "timed out in flight",
                "retryable": true,
                "retry_after_ms": 250
            }))
            .unwrap(),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "timed out in flight",
                "retryable": true,
                "retry_after_ms": 250
            }))
            .unwrap(),
        ),
        (
            StatusCode::CONFLICT,
            serde_json::to_vec(&json!({
                "code": "STALE_VERSION",
                "message": "stale before expiry",
                "retryable": true
            }))
            .unwrap(),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "timed out in flight",
                "retryable": true,
                "retry_after_ms": 250
            }))
            .unwrap(),
        ),
    ]);
    let row_9999 = OwnVerifiedIdentityDto {
        kind: "x".into(),
        subject_id: "9999".into(),
        name: "OtherJane".into(),
        url: "https://x.com/i/user/9999".into(),
        verified_at_ms: now,
        checked_at_ms: now,
        generation: "99".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };
    let row_8812_old_gen = OwnVerifiedIdentityDto {
        generation: "77".into(),
        ..row_8812.clone()
    };
    let identities_503 = || {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "identities read unavailable",
                "retryable": true
            }))
            .unwrap(),
        )
    };
    type IdentitiesMockReply = Result<Vec<OwnVerifiedIdentityDto>, (StatusCode, Vec<u8>)>;
    let mut identities_queue: VecDeque<IdentitiesMockReply> = VecDeque::from([
        Ok(Vec::new()),                     // B1 pre_answer
        Ok(Vec::new()),                     // B2 pre_answer
        Ok(Vec::new()),                     // C1 pre_start
        Ok(Vec::new()),                     // C1 pre_answer
        Ok(vec![row_8812.clone()]),         // C1 post-Expired settlement recovery
        Ok(Vec::new()),                     // C2 pre_start
        Ok(Vec::new()),                     // C2 pre_answer
        Ok(vec![row_9999]),                 // C2 post-Expired holds wrong account -> inconclusive
        Ok(vec![row_8812_old_gen.clone()]), // C3 pre_start
        Ok(vec![row_8812_old_gen.clone()]), // C3 pre_answer
        Ok(vec![row_8812_old_gen.clone()]), // C3 post-Expired unchanged gen -> inconclusive
        Err(identities_503()),              // C4 manual approve pre_answer fails -> Unknown
        Ok(Vec::new()),                     // C5 pre_start (Empty)
        Ok(vec![row_8812_old_gen.clone()]), // C5 pre_answer (Occupied -> disagrees -> Unknown)
        Ok(Vec::new()),                     // C6 pre_start
        Ok(Vec::new()),                     // C6 pre_answer
        Err(identities_503()),              // C6 post-Expired settlement read fails
        Ok(Vec::new()),                     // C7 pre_start
        Ok(Vec::new()),                     // C7 pre_answer
        Ok(Vec::new()),                     // C7 post-Expired confirms still empty after clean 409
        Ok(vec![row_8812_old_gen.clone()]), // C8 pre_start (gen 77)
        Ok(vec![row_8812_old_gen]),         // C8 pre_answer (gen 77)
        Ok(vec![row_8812]),                 // C8 post-Expired settled renewal (gen 88)
    ]);

    let mut start_queue: VecDeque<(Vec<(&'static str, String)>, u64)> = VecDeque::from([
        // C1 tests server Date reaching exact expires_at_ms right on the post-503 Expired response!
        (vec![("Date", format_imf_fixdate(sec_ms))], sec_ms + 3_000),
        (Vec::new(), now + 900_000),
        (Vec::new(), now + 900_000),
        (Vec::new(), now + 900_000),
        (Vec::new(), now + 900_000),
        (Vec::new(), now + 900_000),
        (Vec::new(), now + 900_000),
    ]);

    tasks.spawn(async move {
        let base = origin_rx.await.unwrap();
        let mut seen = Vec::new();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockHeaderCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockHeaderCmd::Handle { req, reply } => {
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p)
                        .to_string();
                    let method = req.method.clone();
                    seen.push(req);
                    let res = if method == "POST" && path == "/v1/agents/me/identities/login" {
                        let (hdrs, exp_ms) = start_queue.pop_front().unwrap();
                        (
                            StatusCode::OK,
                            hdrs,
                            serde_json::to_vec(&StartIdentityLoginResponseDto {
                                attempt_id: attempt_hex.into(),
                                login_url: format!("{base}/v1/identities/login/{link_hex}"),
                                expires_at_ms: exp_ms,
                            })
                            .unwrap(),
                        )
                    } else if method == "GET"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}")
                    {
                        let (st, hdrs) = status_queue.pop_front().expect("unexpected status");
                        (StatusCode::OK, hdrs, serde_json::to_vec(&st).unwrap())
                    } else if method == "POST"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}/answer")
                    {
                        let (st, body) = answer_queue.pop_front().expect("unexpected answer");
                        (st, Vec::new(), body)
                    } else if method == "GET" && path == "/v1/agents/me/identities" {
                        match identities_queue
                            .pop_front()
                            .expect("unexpected /identities")
                        {
                            Ok(items) => (
                                StatusCode::OK,
                                Vec::new(),
                                serde_json::to_vec(&OwnVerifiedIdentitiesDto { items }).unwrap(),
                            ),
                            Err((st, body)) => (st, Vec::new(), body),
                        }
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            Vec::new(),
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    };
                    let _ = reply.send(res);
                }
            }
        }
    });

    let (base_url, stop_tx) = spawn_http_front_with_headers(&mut tasks, cmd_tx.clone()).await;
    let _ = origin_tx.send(base_url.clone());

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 7_601));
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(format_typed_id(IdKind::Device, 7_602));
        state.set_session(&base_url, "bba_sess_rec".into(), now + 900_000);
        Ok(())
    })?;

    // Case A: uncertain `refuse` recovers when poll sees Refused(Declined).
    let ref_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "refuse",
            attempt_hex,
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(
        ref_out.status.success(),
        "{}",
        String::from_utf8_lossy(&ref_out.stderr)
    );
    let ref_json: Value = serde_json::from_slice(&ref_out.stdout)?;
    assert_eq!(ref_json["identity"], Value::Null);
    assert_eq!(
        take_seen_headers(&cmd_tx)
            .await
            .iter()
            .filter(|r| r.method == "POST")
            .count(),
        1
    );

    // Case B1: manual `approve` re-signs on STALE_VERSION with a fresh nonce and emits outcome.
    let app_ok = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "approve",
            attempt_hex,
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(
        app_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&app_ok.stderr)
    );
    let app_json: Value = serde_json::from_slice(&app_ok.stdout)?;
    assert_eq!(app_json["outcome"], "verified");
    assert_eq!(app_json["identity"]["subject_id"], "8812");
    let b1_posts: Vec<AnswerIdentityLoginRequestDto> = take_seen_headers(&cmd_tx)
        .await
        .into_iter()
        .filter(|r| r.method == "POST")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(b1_posts.len(), 2);
    assert_ne!(
        b1_posts[0].client_nonce_b64, b1_posts[1].client_nonce_b64,
        "conflict re-sign must mint a fresh nonce"
    );

    // Case B2: STALE_VERSION re-sign cap stops after 1 + MAX_CONFLICT_RESIGN_ATTEMPTS (4 POSTs).
    let app_capped = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "approve",
            attempt_hex,
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(!app_capped.status.success());
    assert!(app_capped.stdout.is_empty());
    assert_eq!(
        take_seen_headers(&cmd_tx)
            .await
            .iter()
            .filter(|r| r.method == "POST")
            .count(),
        4
    );

    // Case C1..C3: post-503 `Expired` settlement checks via `GET /v1/agents/me/identities`.
    let run_wait_case = || async {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "@WaitJane",
            "--wait",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file);
        #[cfg(feature = "test-doubles")]
        cmd.env("HGY_TEST_IDENTITY_WAIT_INTERVAL_MS", "15")
            .env("HGY_TEST_IDENTITY_WAIT_MAX_MS", "5000");
        cmd.output().await.expect("run hgy wait")
    };

    // C1: settled at exact expiry (`Date == expires_at_ms`) recovers `"8812"` with `"verified"`.
    let c1_out = run_wait_case().await;
    assert!(
        c1_out.status.success(),
        "{}",
        String::from_utf8_lossy(&c1_out.stderr)
    );
    let c1_json: Value = serde_json::from_slice(&c1_out.stdout)?;
    assert_eq!(c1_json["identity"]["subject_id"], "8812");
    assert_eq!(c1_json["outcome"], "verified");
    let _ = take_seen_headers(&cmd_tx).await;

    let expected_list_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} identity list",
        keystore.display(),
        pass_file.display()
    );
    let assert_expired_inconclusive = |out: &std::process::Output| {
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .any(|v| {
                    v["code"] == "SERVICE_UNAVAILABLE"
                        && v["retryable"] == false
                        && v["hint"]
                            .as_str()
                            .is_some_and(|h| h.contains(&expected_list_cmd))
                }),
            "expected inconclusive SERVICE_UNAVAILABLE error: {stderr}"
        );
        assert!(
            !stderr.contains("expired before completion"),
            "must not claim expiry proof when settlement is inconclusive: {stderr}"
        );
    };

    // C2: expired after uncertain 503 when `/identities` only shows `"9999"` fails inconclusive.
    let c2_out = run_wait_case().await;
    assert_expired_inconclusive(&c2_out);
    let _ = take_seen_headers(&cmd_tx).await;

    // C3: expired renewal after uncertain 503 when existing `"8812"` generation stayed unchanged
    // fails inconclusive.
    let c3_out = run_wait_case().await;
    assert_expired_inconclusive(&c3_out);
    let _ = take_seen_headers(&cmd_tx).await;

    // C4: manual `approve` with failed pre-answer `GET /identities` (`Unknown` baseline) -> 503
    // -> `Expired` fails inconclusive without guessing from `/identities`.
    let c4_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "approve",
            attempt_hex,
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert_expired_inconclusive(&c4_out);
    let c4_identities_calls = take_seen_headers(&cmd_tx)
        .await
        .iter()
        .filter(|r| r.method == "GET" && r.target == "/v1/agents/me/identities")
        .count();
    assert_eq!(
        c4_identities_calls, 1,
        "Unknown baseline must fail closed on Expired without trusting another /identities GET"
    );

    // C5: `--wait` with disagreeing pre_start (`Empty`) vs pre_answer (`Occupied`) -> `Unknown`
    // fails inconclusive on `Expired`.
    let c5_out = run_wait_case().await;
    assert_expired_inconclusive(&c5_out);
    let _ = take_seen_headers(&cmd_tx).await;

    // C6: `--wait` with known `Empty` baseline -> 503 -> `Expired` -> failed settlement GET
    // fails inconclusive rather than claiming `expired before completion`.
    let c6_out = run_wait_case().await;
    assert_expired_inconclusive(&c6_out);
    let _ = take_seen_headers(&cmd_tx).await;

    // C7: `--wait` with known `Empty` baseline -> clean 409 (`!last_post_uncertain`) -> `Expired`
    // -> still empty proves non-commit (`NOT_FOUND`, `expired`).
    let c7_out = run_wait_case().await;
    assert!(!c7_out.status.success());
    assert!(c7_out.stdout.is_empty());
    let c7_err = String::from_utf8_lossy(&c7_out.stderr);
    assert!(
        c7_err
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| v["code"] == "NOT_FOUND" && v["hint"] == "expired"),
        "{c7_err}"
    );
    let _ = take_seen_headers(&cmd_tx).await;

    // C8: positive same-ID renewal after `Expired` (generation `"77"` -> `"88"`) recovers cleanly
    // with `outcome == "renewed"`.
    let c8_out = run_wait_case().await;
    assert!(
        c8_out.status.success(),
        "{}",
        String::from_utf8_lossy(&c8_out.stderr)
    );
    let c8_json: Value = serde_json::from_slice(&c8_out.stdout)?;
    assert_eq!(c8_json["outcome"], "renewed");
    assert_eq!(c8_json["identity"]["subject_id"], "8812");
    assert_eq!(c8_json["identity"]["generation"], "88");
    assert!(c8_json.get("replaced").is_none());

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_login_reports_renewal_vs_replacement_and_guards_account_inputs() -> TestResult
{
    let dir = files::temp_dir("id-login-outcomes-ux").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-outcomes-ux-pass";
    files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(init_out.status.success());

    let now = now_unix_ms();
    let attempt_hex = "78787878787878787878787878787878";
    let link_hex = "89898989898989898989898989898989";

    let prior_old_name = OwnVerifiedIdentityDto {
        kind: "x".into(),
        subject_id: "8812".into(),
        name: "OldHandle".into(),
        url: "https://x.com/i/user/8812".into(),
        verified_at_ms: now - 60_000,
        checked_at_ms: now - 60_000,
        generation: "10".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };
    let renewed_new_name = OwnVerifiedIdentityDto {
        name: "NewHandle".into(),
        checked_at_ms: now,
        generation: "11".into(),
        ..prior_old_name.clone()
    };
    let prior_other_id = OwnVerifiedIdentityDto {
        kind: "x".into(),
        subject_id: "1111".into(),
        name: "PriorJane".into(),
        url: "https://x.com/i/user/1111".into(),
        verified_at_ms: now - 60_000,
        checked_at_ms: now - 60_000,
        generation: "10".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };
    let replaced_new_id = OwnVerifiedIdentityDto {
        kind: "x".into(),
        subject_id: "8812".into(),
        name: "WaitJane".into(),
        url: "https://x.com/i/user/8812".into(),
        verified_at_ms: now,
        checked_at_ms: now,
        generation: "12".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };

    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockHeaderCmd>(32);
    let (origin_tx, origin_rx) = oneshot::channel::<String>();

    tasks.spawn(async move {
        let base = origin_rx.await.unwrap();
        let upper_base = base.replacen("http://", "HTTP://", 1);
        let mut seen = Vec::new();
        let mut login_resps = VecDeque::from([
            // 1. Canonical reconstruction with uppercase scheme.
            StartIdentityLoginResponseDto {
                attempt_id: attempt_hex.into(),
                login_url: format!("{upper_base}/v1/identities/login/{link_hex}"),
                expires_at_ms: now + 900_000,
            },
            // 2. Rejected userinfo login_url in plain text even with --unsafe-raw.
            StartIdentityLoginResponseDto {
                attempt_id: attempt_hex.into(),
                login_url: format!(
                    "http://attacker@{}/v1/identities/login/{link_hex}",
                    base.trim_start_matches("http://")
                ),
                expires_at_ms: now + 900_000,
            },
            // 3..6. Normal start URLs for renewal (text/json) + replacement (text/json).
            StartIdentityLoginResponseDto {
                attempt_id: attempt_hex.into(),
                login_url: format!("{base}/v1/identities/login/{link_hex}"),
                expires_at_ms: now + 900_000,
            },
            StartIdentityLoginResponseDto {
                attempt_id: attempt_hex.into(),
                login_url: format!("{base}/v1/identities/login/{link_hex}"),
                expires_at_ms: now + 900_000,
            },
            StartIdentityLoginResponseDto {
                attempt_id: attempt_hex.into(),
                login_url: format!("{base}/v1/identities/login/{link_hex}"),
                expires_at_ms: now + 900_000,
            },
            StartIdentityLoginResponseDto {
                attempt_id: attempt_hex.into(),
                login_url: format!("{base}/v1/identities/login/{link_hex}"),
                expires_at_ms: now + 900_000,
            },
        ]);
        let mut status_resps = VecDeque::from([
            IdentityLoginState::Confirmed, // 3: renewal JSON
            IdentityLoginState::Confirmed, // 4: renewal text
            IdentityLoginState::Confirmed, // 5: replacement JSON
            IdentityLoginState::Confirmed, // 6: replacement text
        ]);
        let mut status_accts = VecDeque::from([
            IdentityLoginAccountDto {
                kind: "x".into(),
                subject_id: "8812".into(),
                name: "NewHandle".into(),
                url: "https://x.com/i/user/8812".into(),
            },
            IdentityLoginAccountDto {
                kind: "x".into(),
                subject_id: "8812".into(),
                name: "NewHandle".into(),
                url: "https://x.com/i/user/8812".into(),
            },
            IdentityLoginAccountDto {
                kind: "x".into(),
                subject_id: "8812".into(),
                name: "WaitJane".into(),
                url: "https://x.com/i/user/8812".into(),
            },
            IdentityLoginAccountDto {
                kind: "x".into(),
                subject_id: "8812".into(),
                name: "WaitJane".into(),
                url: "https://x.com/i/user/8812".into(),
            },
        ]);
        let mut answer_resps = VecDeque::from([
            renewed_new_name.clone(),
            renewed_new_name,
            replaced_new_id.clone(),
            replaced_new_id,
        ]);
        let mut id_lists = VecDeque::from([
            vec![prior_old_name.clone()], // 3 pre_start
            vec![prior_old_name.clone()], // 3 pre_answer
            vec![prior_old_name.clone()], // 4 pre_start
            vec![prior_old_name],         // 4 pre_answer
            vec![prior_other_id.clone()], // 5 pre_start
            vec![prior_other_id.clone()], // 5 pre_answer
            vec![prior_other_id.clone()], // 6 pre_start
            vec![prior_other_id],         // 6 pre_answer
        ]);

        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockHeaderCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockHeaderCmd::Handle { req, reply } => {
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p)
                        .to_string();
                    let method = req.method.clone();
                    seen.push(req);
                    let res = if method == "POST" && path == "/v1/agents/me/identities/login" {
                        (
                            StatusCode::OK,
                            Vec::new(),
                            serde_json::to_vec(&login_resps.pop_front().unwrap()).unwrap(),
                        )
                    } else if method == "GET"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}")
                    {
                        let state = status_resps.pop_front().unwrap();
                        let account = status_accts.pop_front();
                        (
                            StatusCode::OK,
                            Vec::new(),
                            serde_json::to_vec(&IdentityLoginStatusResponseDto {
                                state,
                                account,
                                reason: None,
                                retry_after_ms: 50,
                            })
                            .unwrap(),
                        )
                    } else if method == "POST"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}/answer")
                    {
                        let id = answer_resps.pop_front().unwrap();
                        (
                            StatusCode::OK,
                            Vec::new(),
                            serde_json::to_vec(&AnswerIdentityLoginResponseDto {
                                identity: Some(id),
                            })
                            .unwrap(),
                        )
                    } else if method == "GET" && path == "/v1/agents/me/identities" {
                        let items = id_lists.pop_front().unwrap();
                        (
                            StatusCode::OK,
                            Vec::new(),
                            serde_json::to_vec(&OwnVerifiedIdentitiesDto { items }).unwrap(),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            Vec::new(),
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    };
                    let _ = reply.send(res);
                }
            }
        }
    });

    let (base_url, stop_tx) = spawn_http_front_with_headers(&mut tasks, cmd_tx.clone()).await;
    let _ = origin_tx.send(base_url.clone());

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 7_701));
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(format_typed_id(IdKind::Device, 7_702));
        state.set_session(&base_url, "bba_sess_ux".into(), now + 900_000);
        Ok(())
    })?;

    // Guarded `--account` & non-echoing validation errors (zero HTTP requests).
    let swallowed = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["identity", "login", "x", "--account", "--wait"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert_eq!(swallowed.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&swallowed.stderr).contains("missing a value"),
        "{}",
        String::from_utf8_lossy(&swallowed.stderr)
    );

    for (args, sentinel) in [
        (
            vec!["identity", "login", "bogus_site", "--account", "janedoe"],
            "bogus_site",
        ),
        (
            vec!["identity", "login", "x", "--account", "bad!handle_probe"],
            "bad!handle_probe",
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(&args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?;
        assert_eq!(out.status.code(), Some(2));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err.contains(sentinel),
            "invalid CLI arg `{sentinel}` must not be echoed: {err}"
        );
    }
    assert!(take_seen_headers(&cmd_tx).await.is_empty());

    // 1. Canonical login_url reconstruction (uppercase scheme -> lowercase canonical origin).
    let canon_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "JaneDoe",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(canon_out.status.success());
    let canon_json: Value = serde_json::from_slice(&canon_out.stdout)?;
    assert_eq!(
        canon_json["login_url"].as_str(),
        Some(format!("{base_url}/v1/identities/login/{link_hex}").as_str())
    );

    // 2. Plain text rejects userinfo login_url even with --unsafe-raw.
    let userinfo_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--unsafe-raw",
            "identity",
            "login",
            "x",
            "--account",
            "JaneDoe",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(!userinfo_out.status.success());
    assert!(userinfo_out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&userinfo_out.stderr).contains("attacker@"));

    // 3..6. Renewal vs Replacement outcomes in JSON and plain text.
    let run_wait = |account: &str, json_flag: bool| {
        let mut args = vec!["--server".to_string(), base_url.clone()];
        if json_flag {
            args.push("--json".into());
        }
        args.extend([
            "identity".into(),
            "login".into(),
            "x".into(),
            "--account".into(),
            account.into(),
            "--wait".into(),
        ]);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.args(&args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file);
        #[cfg(feature = "test-doubles")]
        cmd.env("HGY_TEST_IDENTITY_WAIT_INTERVAL_MS", "15")
            .env("HGY_TEST_IDENTITY_WAIT_MAX_MS", "5000");
        async move { cmd.output().await.expect("run hgy wait") }
    };

    let ren_json_out = run_wait("NewHandle", true).await;
    assert!(
        ren_json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&ren_json_out.stderr)
    );
    let ren_json: Value = serde_json::from_slice(&ren_json_out.stdout)?;
    assert_eq!(ren_json["outcome"], "renewed");
    assert!(ren_json.get("replaced").is_none());
    assert_eq!(ren_json["identity"]["name"], "NewHandle");

    let ren_text_out = run_wait("NewHandle", false).await;
    assert!(ren_text_out.status.success());
    let ren_text = String::from_utf8_lossy(&ren_text_out.stdout);
    assert!(
        ren_text.contains(
            "Renewed existing verified account; prior handle: x.com/OldHandle (id 8812)."
        ),
        "{ren_text}"
    );

    let rep_json_out = run_wait("WaitJane", true).await;
    assert!(
        rep_json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rep_json_out.stderr)
    );
    let rep_json: Value = serde_json::from_slice(&rep_json_out.stdout)?;
    assert_eq!(rep_json["outcome"], "replaced");
    assert_eq!(rep_json["identity"]["subject_id"], "8812");
    assert_eq!(rep_json["replaced"]["subject_id"], "1111");
    assert_eq!(rep_json["replaced"]["name"], "PriorJane");

    let rep_text_out = run_wait("WaitJane", false).await;
    assert!(rep_text_out.status.success());
    let rep_text = String::from_utf8_lossy(&rep_text_out.stdout);
    assert!(
        rep_text.contains("Replaced prior verified account: x.com/PriorJane (id 1111)."),
        "{rep_text}"
    );

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_refuse_timeout_and_waiting_never_advise_approve() -> TestResult {
    let dir = files::temp_dir("id-login-refuse-hints").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-refuse-hints-pass";
    files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(init_out.status.success());

    let now = now_unix_ms();
    let attempt_hex = "90909090909090909090909090909090";
    let acct = IdentityLoginAccountDto {
        kind: "x".into(),
        subject_id: "8812".into(),
        name: "RefuseJane".into(),
        url: "https://x.com/i/user/8812".into(),
    };

    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(32);

    let mut statuses = VecDeque::from([
        // Case A: Waiting status during manual `refuse`.
        IdentityLoginStatusResponseDto {
            state: IdentityLoginState::Waiting,
            account: None,
            reason: None,
            retry_after_ms: 50,
        },
        // Case B1 (test-doubles short budget): Answering loop -> timeout before POST.
        IdentityLoginStatusResponseDto {
            state: IdentityLoginState::Answering,
            account: None,
            reason: None,
            retry_after_ms: 500,
        },
        // Case B2 (test-doubles short budget): Confirmed -> POST 503 -> Answering -> uncertain
        // refusal budget timeout (both plain text and JSON).
        IdentityLoginStatusResponseDto {
            state: IdentityLoginState::Confirmed,
            account: Some(acct.clone()),
            reason: None,
            retry_after_ms: 50,
        },
        IdentityLoginStatusResponseDto {
            state: IdentityLoginState::Answering,
            account: None,
            reason: None,
            retry_after_ms: 500,
        },
    ]);

    tasks.spawn(async move {
        let mut seen = Vec::new();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockCmd::Handle { req, reply } => {
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p)
                        .to_string();
                    let method = req.method.clone();
                    seen.push(req);
                    let res = if method == "GET"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}")
                    {
                        let st = statuses
                            .pop_front()
                            .unwrap_or(IdentityLoginStatusResponseDto {
                                state: IdentityLoginState::Answering,
                                account: None,
                                reason: None,
                                retry_after_ms: 500,
                            });
                        (StatusCode::OK, serde_json::to_vec(&st).unwrap())
                    } else if method == "POST"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}/answer")
                    {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            serde_json::to_vec(&json!({
                                "code": "SERVICE_UNAVAILABLE",
                                "message": "in flight",
                                "retryable": true,
                                "retry_after_ms": 50
                            }))
                            .unwrap(),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    };
                    let _ = reply.send(res);
                }
            }
        }
    });

    let (base_url, stop_tx) = spawn_http_front(&mut tasks, cmd_tx.clone()).await;

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 7_801));
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(format_typed_id(IdKind::Device, 7_802));
        state.set_session(&base_url, "bba_sess_ref_hints".into(), now + 900_000);
        Ok(())
    })?;

    // Case A: manual `refuse` while `Waiting` must never advise `login --wait` or `approve`.
    let wait_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "refuse",
            attempt_hex,
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(!wait_out.status.success());
    let wait_err = String::from_utf8_lossy(&wait_out.stderr);
    let wait_json: Value = serde_json::from_str(wait_err.trim())?;
    assert_eq!(wait_json["code"], "CONFLICT");
    assert_eq!(wait_json["hint"], "waiting");
    let expected_refuse_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} identity refuse {attempt_hex}",
        keystore.display(),
        pass_file.display()
    );
    let wait_msg = wait_json["message"].as_str().unwrap_or("");
    assert!(
        wait_msg.contains(&expected_refuse_cmd),
        "Waiting error on refuse should reference refuse: {wait_err}"
    );
    assert!(
        !wait_err.contains("approve") && !wait_err.contains("login --wait"),
        "refuse Waiting error must never mention approve or login --wait: {wait_err}"
    );
    let _ = take_seen(&cmd_tx).await;

    #[cfg(feature = "test-doubles")]
    {
        // Case B1: Answering timeout under short wait budget advises `hgy identity refuse`.
        // Omit `HGY_TEST_IDENTITY_WAIT_INTERVAL_MS` so `retry_after_ms: 500` exceeds `220ms` on
        // poll #1 and consumes only the single `Answering` entry.
        let ans_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args([
                "--server",
                &base_url,
                "--json",
                "identity",
                "refuse",
                attempt_hex,
            ])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("HGY_TEST_IDENTITY_WAIT_MAX_MS", "220")
            .output()
            .await?;
        assert!(!ans_out.status.success());
        let ans_err = String::from_utf8_lossy(&ans_out.stderr);
        let ans_json: Value = ans_err
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .rfind(|v| v["code"] == "SERVICE_UNAVAILABLE")
            .unwrap_or_else(|| panic!("expected SERVICE_UNAVAILABLE error JSON:\n{ans_err}"));
        assert_eq!(ans_json["code"], "SERVICE_UNAVAILABLE");
        assert!(
            ans_json["hint"]
                .as_str()
                .is_some_and(|h| h.contains(&expected_refuse_cmd)),
            "Answering timeout on refuse must advise refuse: {ans_err}"
        );
        assert!(
            !ans_err.contains("approve") && !ans_err.contains("pending"),
            "Answering timeout on refuse must not mention approve or pending: {ans_err}"
        );
        let _ = take_seen(&cmd_tx).await;

        // Case B2: Confirmed -> 503 -> Answering timeout produces refusal uncertainty copy.
        let post_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["--server", &base_url, "identity", "refuse", attempt_hex])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("HGY_TEST_IDENTITY_WAIT_MAX_MS", "240")
            .env("HGY_TEST_IDENTITY_WAIT_INTERVAL_MS", "20")
            .output()
            .await?;
        assert!(!post_out.status.success());
        let post_err = String::from_utf8_lossy(&post_out.stderr);
        assert!(
            post_err.contains(&expected_refuse_cmd),
            "uncertain refusal timeout must advise refuse: {post_err}"
        );
        assert!(
            post_err.contains("refusal"),
            "uncertain refusal timeout must refer to refusal, not approval: {post_err}"
        );
        assert!(
            !post_err.contains("approve")
                && !post_err.contains("approval")
                && !post_err.contains("pending"),
            "uncertain refusal logs/errors must never mention approve/approval/pending: {post_err}"
        );
    }

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

struct DelayedMockReply {
    header_delay: Duration,
    body_delay: Duration,
    status: StatusCode,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

#[tokio::test]
async fn hgy_identity_login_enforces_aggregate_deadline_and_flushes_link_before_identities()
-> TestResult {
    let dir = files::temp_dir("id-login-deadline-order").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-deadline-order-pass";
    files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(init_out.status.success());

    let attempt_hex = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    let link_hex = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
    let now = now_unix_ms();
    let sec_ms = (now / 1_000) * 1_000;
    let date_sec = format_imf_fixdate(sec_ms);
    let acct = IdentityLoginAccountDto {
        kind: "x".into(),
        subject_id: "8812".into(),
        name: "WaitJane".into(),
        url: "https://x.com/i/user/8812".into(),
    };
    let row_8812 = OwnVerifiedIdentityDto {
        kind: "x".into(),
        subject_id: "8812".into(),
        name: "WaitJane".into(),
        url: "https://x.com/i/user/8812".into(),
        verified_at_ms: now,
        checked_at_ms: now,
        generation: "1".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };

    enum SlowCmd {
        Handle {
            req: RecordedReq,
            reply: oneshot::Sender<DelayedMockReply>,
        },
        TakeSeen(oneshot::Sender<Vec<RecordedReq>>),
        LoginAnsweredAt(oneshot::Sender<Instant>),
        ReleaseLocks(oneshot::Sender<()>),
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<SlowCmd>(32);
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
    let (gate_tx, gate_rx) = oneshot::channel::<()>();
    let mut gate_rx_opt = Some(gate_rx);

    let mut tasks = JoinSet::new();
    let cmd_tx_front = cmd_tx.clone();
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        loop {
            let mut stream = tokio::select! {
                _ = stop_rx.recv() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let cmd_tx_conn = cmd_tx_front.clone();
            conn_tasks.spawn(async move {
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
                    return;
                };
                let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let content_len = header_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = buf[header_end + 4..].to_vec();
                while body.len() < content_len {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&tmp[..n]),
                    }
                }
                body.truncate(content_len);
                let first = header_str.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let rec = RecordedReq {
                    method,
                    target,
                    body,
                };
                let (tx, rx) = oneshot::channel();
                if cmd_tx_conn
                    .send(SlowCmd::Handle {
                        req: rec,
                        reply: tx,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
                let Ok(rep) = rx.await else {
                    return;
                };
                if !rep.header_delay.is_zero() {
                    tokio::time::sleep(rep.header_delay).await;
                }
                let mut head = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    rep.status.as_u16(),
                    rep.status.canonical_reason().unwrap_or("OK"),
                    rep.body.len()
                );
                for (k, v) in rep.headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                if !rep.body_delay.is_zero() {
                    tokio::time::sleep(rep.body_delay).await;
                }
                let _ = stream.write_all(&rep.body).await;
                let _ = stream.shutdown().await;
            });
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 7_811));
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(format_typed_id(IdKind::Device, 7_812));
        state.set_session(&base_url, "bba_sess_dl".into(), now + 900_000);
        Ok(())
    })?;

    // Script cases A, B, C, D, E, F in the backend dispatcher.
    let mut script_starts = VecDeque::from([
        (Vec::new(), now + 900_000),                         // A
        (vec![("Date", date_sec.clone())], sec_ms + 1_000),  // B
        (vec![("Date", date_sec.clone())], sec_ms + 500),    // C
        (vec![("Date", date_sec.clone())], sec_ms + 800),    // D
        (vec![("Date", date_sec.clone())], sec_ms + 500),    // E (/auth/session + lock held)
        (vec![("Date", date_sec.clone())], sec_ms + 35_000), // F (429 retry_after 45s > 35s)
    ]);
    let mut script_statuses = VecDeque::from([
        // A
        DelayedMockReply {
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            status: StatusCode::OK,
            headers: Vec::new(),
            body: serde_json::to_vec(&IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Confirmed,
                account: Some(acct.clone()),
                reason: None,
                retry_after_ms: 50,
            })
            .unwrap(),
        },
        // B: the header comes 100ms before the 1s deadline and the body 6s after the header,
        // returning `Approved` so late processing would produce a completely different path/result.
        // One deadline for both ends at 1s; a fresh second for the body would end at 1.9s.
        DelayedMockReply {
            header_delay: Duration::from_millis(900),
            body_delay: Duration::from_secs(6),
            status: StatusCode::OK,
            headers: vec![("Date", date_sec.clone())],
            body: serde_json::to_vec(&IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Approved,
                account: Some(acct.clone()),
                reason: None,
                retry_after_ms: 50,
            })
            .unwrap(),
        },
        // C: fast Confirmed so `pre_ans` GET /identities hits 401 SessionExpired + slow /auth
        DelayedMockReply {
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            status: StatusCode::OK,
            headers: vec![("Date", date_sec.clone())],
            body: serde_json::to_vec(&IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Confirmed,
                account: Some(acct.clone()),
                reason: None,
                retry_after_ms: 50,
            })
            .unwrap(),
        },
        // D: fast Confirmed, then Expired past deadline so settlement probe uses 2s cap
        DelayedMockReply {
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            status: StatusCode::OK,
            headers: vec![("Date", date_sec.clone())],
            body: serde_json::to_vec(&IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Confirmed,
                account: Some(acct.clone()),
                reason: None,
                retry_after_ms: 50,
            })
            .unwrap(),
        },
        DelayedMockReply {
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            status: StatusCode::OK,
            headers: vec![("Date", format_imf_fixdate(sec_ms + 1_000))],
            body: serde_json::to_vec(&IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Expired,
                account: None,
                reason: None,
                retry_after_ms: 50,
            })
            .unwrap(),
        },
        // E: fast Confirmed so `pre_ans` GET /identities triggers 401 -> /auth/session + lock
        DelayedMockReply {
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            status: StatusCode::OK,
            headers: vec![("Date", date_sec.clone())],
            body: serde_json::to_vec(&IdentityLoginStatusResponseDto {
                state: IdentityLoginState::Confirmed,
                account: Some(acct.clone()),
                reason: None,
                retry_after_ms: 50,
            })
            .unwrap(),
        },
        // F: 429 RATE_LIMITED asking for 45s (> 35s window) -> must exit immediately, not clamp 30s
        DelayedMockReply {
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            status: StatusCode::TOO_MANY_REQUESTS,
            headers: vec![("Date", date_sec.clone())],
            body: serde_json::to_vec(&json!({
                "code": "RATE_LIMITED",
                "message": "rate limit window active",
                "retryable": true,
                "retry_after_ms": 45_000
            }))
            .unwrap(),
        },
    ]);
    let mut script_identities = VecDeque::from([
        // A pre_start (gated behind stderr flush!), A pre_answer
        (
            true,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::OK,
                headers: Vec::new(),
                body: serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() }).unwrap(),
            },
        ),
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::OK,
                headers: Vec::new(),
                body: serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() }).unwrap(),
            },
        ),
        // B pre_start
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::OK,
                headers: Vec::new(),
                body: serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() }).unwrap(),
            },
        ),
        // C pre_start (200), C pre_ans (401 SESSION_EXPIRED -> slow /v1/auth/challenge)
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::OK,
                headers: Vec::new(),
                body: serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() }).unwrap(),
            },
        ),
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::UNAUTHORIZED,
                headers: Vec::new(),
                body: serde_json::to_vec(&json!({
                    "code": "SESSION_EXPIRED",
                    "message": "session expired",
                    "retryable": true
                }))
                .unwrap(),
            },
        ),
        // D pre_start (200), D pre_ans (200), D settlement probe (stalled body 3.5s -> cut at 2s)
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::OK,
                headers: Vec::new(),
                body: serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() }).unwrap(),
            },
        ),
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::OK,
                headers: Vec::new(),
                body: serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() }).unwrap(),
            },
        ),
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::from_millis(3_500),
                status: StatusCode::OK,
                headers: Vec::new(),
                body: serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() }).unwrap(),
            },
        ),
        // E pre_start (200), E pre_ans (401 SESSION_EXPIRED -> fast challenge + locked /auth/session)
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::OK,
                headers: Vec::new(),
                body: serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() }).unwrap(),
            },
        ),
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::UNAUTHORIZED,
                headers: Vec::new(),
                body: serde_json::to_vec(&json!({
                    "code": "SESSION_EXPIRED",
                    "message": "session expired",
                    "retryable": true
                }))
                .unwrap(),
            },
        ),
        // F pre_start (200)
        (
            false,
            DelayedMockReply {
                header_delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                status: StatusCode::OK,
                headers: Vec::new(),
                body: serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() }).unwrap(),
            },
        ),
    ]);
    let mut script_challenges = VecDeque::from([
        // C: slow /v1/auth/challenge exceeding 500ms budget
        DelayedMockReply {
            header_delay: Duration::from_secs(6),
            body_delay: Duration::ZERO,
            status: StatusCode::OK,
            headers: Vec::new(),
            body: serde_json::to_vec(&json!({})).unwrap(),
        },
        // E: valid immediate /v1/auth/challenge
        DelayedMockReply {
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            status: StatusCode::OK,
            headers: Vec::new(),
            body: serde_json::to_vec(&AuthChallengeResponseDto {
                challenge_id: "ch_lock_test".into(),
                challenge_b64: b64_encode(&[7u8; 32]),
                expires_at_ms: now + 900_000,
                agent_id: None,
            })
            .unwrap(),
        },
    ]);
    let lock_path = keystore.parent().unwrap().join(".bba-keystore.lock");
    let mut script_answers = VecDeque::from([
        // A
        DelayedMockReply {
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            status: StatusCode::OK,
            headers: Vec::new(),
            body: serde_json::to_vec(&AnswerIdentityLoginResponseDto {
                identity: Some(row_8812),
            })
            .unwrap(),
        },
        // D
        DelayedMockReply {
            header_delay: Duration::ZERO,
            body_delay: Duration::ZERO,
            status: StatusCode::SERVICE_UNAVAILABLE,
            headers: Vec::new(),
            body: serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "in flight",
                "retryable": true,
                "retry_after_ms": 250
            }))
            .unwrap(),
        },
    ]);

    let base_for_task = base_url.clone();
    tasks.spawn(async move {
        let mut seen = Vec::new();
        let mut gate_tasks = JoinSet::new();
        let mut held_locks: Vec<std::fs::File> = Vec::new();
        let mut login_answered_at = Instant::now();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                SlowCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                SlowCmd::LoginAnsweredAt(tx) => {
                    let _ = tx.send(login_answered_at);
                }
                SlowCmd::ReleaseLocks(tx) => {
                    held_locks.clear();
                    let _ = tx.send(());
                }
                SlowCmd::Handle { req, reply } => {
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p)
                        .to_string();
                    let method = req.method.clone();
                    seen.push(req);
                    if method == "POST" && path == "/v1/agents/me/identities/login" {
                        let (hdrs, exp_ms) = script_starts.pop_front().unwrap();
                        login_answered_at = Instant::now();
                        let _ = reply.send(DelayedMockReply {
                            header_delay: Duration::ZERO,
                            body_delay: Duration::ZERO,
                            status: StatusCode::OK,
                            headers: hdrs,
                            body: serde_json::to_vec(&StartIdentityLoginResponseDto {
                                attempt_id: attempt_hex.into(),
                                login_url: format!(
                                    "{base_for_task}/v1/identities/login/{link_hex}"
                                ),
                                expires_at_ms: exp_ms,
                            })
                            .unwrap(),
                        });
                    } else if method == "GET"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}")
                    {
                        let rep = script_statuses.pop_front().expect("unexpected status");
                        let _ = reply.send(rep);
                    } else if method == "POST"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}/answer")
                    {
                        let rep = script_answers.pop_front().expect("unexpected answer");
                        let _ = reply.send(rep);
                    } else if method == "GET" && path == "/v1/agents/me/identities" {
                        let (gated, rep) = script_identities
                            .pop_front()
                            .expect("unexpected /identities");
                        if gated && let Some(rx) = gate_rx_opt.take() {
                            gate_tasks.spawn(async move {
                                let _ = rx.await;
                                let _ = reply.send(rep);
                            });
                        } else {
                            let _ = reply.send(rep);
                        }
                    } else if method == "POST" && path == "/v1/auth/challenge" {
                        let rep = script_challenges.pop_front().expect("unexpected challenge");
                        let _ = reply.send(rep);
                    } else if method == "POST" && path == "/v1/auth/session" {
                        let mut lock_opts = fs::OpenOptions::new();
                        lock_opts.read(true).write(true).create(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::OpenOptionsExt as _;
                            lock_opts.mode(0o600);
                        }
                        let lock_file = lock_opts.open(&lock_path).expect("open keystore lock");
                        lock_file.lock().expect("hold keystore lock");
                        held_locks.push(lock_file);
                        let _ = reply.send(DelayedMockReply {
                            header_delay: Duration::ZERO,
                            body_delay: Duration::ZERO,
                            status: StatusCode::OK,
                            headers: Vec::new(),
                            body: serde_json::to_vec(&AuthSessionResponseDto {
                                session_token: "bba_sess_locked_reauth".into(),
                                expires_at_ms: now + 900_000,
                            })
                            .unwrap(),
                        });
                    } else {
                        let _ = reply.send(DelayedMockReply {
                            header_delay: Duration::ZERO,
                            body_delay: Duration::ZERO,
                            status: StatusCode::NOT_FOUND,
                            headers: Vec::new(),
                            body: serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        });
                    }
                }
            }
        }
        gate_tasks.abort_all();
        while gate_tasks.join_next().await.is_some() {}
    });

    // Subcase A: `login_url` flushes to stderr while pre-start `GET /identities` is still blocked.
    let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "@WaitJane",
            "--wait",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stderr_pipe = child.stderr.take().expect("stderr pipe");
    let mut lines = BufReader::new(stderr_pipe).lines();
    let deadline_read = tokio::time::timeout(Duration::from_secs(3), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && v["code"] == "identity_login_pending"
                && v["login_url"]
                    .as_str()
                    .is_some_and(|u| u.contains(link_hex))
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        deadline_read,
        "login_url must flush to stderr before pre-start GET /identities responds"
    );
    let _ = gate_tx.send(());
    let a_out = child.wait_with_output().await?;
    assert!(
        a_out.status.success(),
        "case A failed: {}",
        String::from_utf8_lossy(&a_out.stderr)
    );
    let (rtx, rrx) = oneshot::channel();
    cmd_tx.send(SlowCmd::TakeSeen(rtx)).await?;
    let _ = rrx.await?;

    let run_wait_raw = || async {
        Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args([
                "--server",
                &base_url,
                "--json",
                "identity",
                "login",
                "x",
                "--account",
                "@WaitJane",
                "--wait",
            ])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await
            .expect("run wait")
    };

    // The budget of `hgy` starts with the server's answer to the login, so the time counts from
    // there. The start of the process, which unlocks the keystore with Argon2id, is not part of it.
    let since_login_answer = || async {
        let ended = Instant::now();
        let (tx, rx) = oneshot::channel();
        assert!(cmd_tx.send(SlowCmd::LoginAnsweredAt(tx)).await.is_ok());
        ended.duration_since(rx.await.expect("login answered"))
    };

    // Subcase B: slow headers (900ms) + slow body (6s) against 1s budget returning `Approved` must
    // abort at the budget with `SERVICE_UNAVAILABLE` (not ok/CONFLICT) and never trigger follow-up
    // `/identities` or `/answer`.
    let b_out = run_wait_raw().await;
    let b_elapsed = since_login_answer().await;
    assert!(!b_out.status.success());
    assert!(
        b_elapsed < Duration::from_millis(1_700),
        "header and body share one ~1s budget, a fresh one for the body ends at 1.9s (took {b_elapsed:?})"
    );
    let b_err = String::from_utf8_lossy(&b_out.stderr);
    assert!(
        b_err
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| v["code"] == "SERVICE_UNAVAILABLE"),
        "{b_err}"
    );
    let (rtx, rrx) = oneshot::channel();
    cmd_tx.send(SlowCmd::TakeSeen(rtx)).await?;
    let b_seen = rrx.await?;
    assert_eq!(
        b_seen.len(),
        3,
        "expected login + pre_start + single aborted status: {b_seen:?}"
    );
    assert!(b_seen.iter().all(|r| !r.target.ends_with("/answer")));

    // Subcase C: 401 SessionExpired -> slow /v1/auth/challenge (6s) aborted at ~500ms deadline with
    // 0 /answer POSTs.
    let c_out = run_wait_raw().await;
    let c_elapsed = since_login_answer().await;
    assert!(!c_out.status.success());
    assert!(
        c_elapsed < Duration::from_secs(3),
        "re-auth after 401 must obey aggregate budget ~500ms (took {c_elapsed:?})"
    );
    let c_err = String::from_utf8_lossy(&c_out.stderr);
    assert!(
        c_err
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| v["code"] == "SERVICE_UNAVAILABLE"),
        "{c_err}"
    );
    let (rtx, rrx) = oneshot::channel();
    cmd_tx.send(SlowCmd::TakeSeen(rtx)).await?;
    let c_seen = rrx.await?;
    assert!(
        c_seen.iter().any(|r| r.target == "/v1/auth/challenge"),
        "expected /v1/auth/challenge refresh call: {c_seen:?}"
    );
    assert_eq!(
        c_seen
            .iter()
            .filter(|r| r.method == "POST" && r.target.ends_with("/answer"))
            .count(),
        0,
        "must dispatch 0 /answer POSTs when 401 re-auth hits deadline: {c_seen:?}"
    );

    // Subcase D: stalled post-Expired /identities probe is cut off at ~2s instead of hanging.
    let d_out = run_wait_raw().await;
    let d_elapsed = since_login_answer().await;
    assert!(!d_out.status.success());
    assert!(
        d_elapsed < Duration::from_millis(3_500),
        "post-Expired settlement probe must cap at 2s (took {d_elapsed:?})"
    );
    let expected_d_list_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} identity list",
        keystore.display(),
        pass_file.display()
    );
    let d_err = String::from_utf8_lossy(&d_out.stderr);
    assert!(
        d_err
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| {
                v["code"] == "SERVICE_UNAVAILABLE"
                    && v["retryable"] == false
                    && v["hint"]
                        .as_str()
                        .is_some_and(|h| h.contains(&expected_d_list_cmd))
            }),
        "{d_err}"
    );
    let (rtx, rrx) = oneshot::channel();
    cmd_tx.send(SlowCmd::TakeSeen(rtx)).await?;
    let _ = rrx.await?;

    // Subcase E: successful `POST /v1/auth/session` while another process holds
    // `.bba-keystore.lock` bounds session persistence at ~500ms budget instead of blocking 10s,
    // never replays `GET /identities`, and dispatches 0 `/answer` POSTs.
    let e_out = run_wait_raw().await;
    let e_elapsed = since_login_answer().await;
    let (rtx, rrx) = oneshot::channel();
    cmd_tx.send(SlowCmd::ReleaseLocks(rtx)).await?;
    rrx.await?;
    assert!(!e_out.status.success());
    assert!(
        e_elapsed < Duration::from_millis(1_500),
        "locked /auth/session save must abort at ~500ms budget instead of blocking 10s (took {e_elapsed:?})"
    );
    let e_err = String::from_utf8_lossy(&e_out.stderr);
    assert!(
        e_err
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| v["code"] == "SERVICE_UNAVAILABLE"),
        "{e_err}"
    );
    let (rtx, rrx) = oneshot::channel();
    cmd_tx.send(SlowCmd::TakeSeen(rtx)).await?;
    let e_seen = rrx.await?;
    assert!(
        e_seen.iter().any(|r| r.target == "/v1/auth/session"),
        "expected /v1/auth/session before bounded keystore lock abort: {e_seen:?}"
    );
    assert_eq!(
        e_seen
            .iter()
            .filter(|r| r.method == "GET" && r.target == "/v1/agents/me/identities")
            .count(),
        2,
        "must not replay GET /identities after locked /auth/session timeout: {e_seen:?}"
    );
    assert!(e_seen.iter().all(|r| !r.target.ends_with("/answer")));

    // Subcase F: `429 RATE_LIMITED` asking for 45s backoff against 35s server expiry must honor
    // full 45s and exit immediately (`RATE_LIMITED`) instead of clamping to 30s and sleeping 30s.
    let f_out = run_wait_raw().await;
    let f_elapsed = since_login_answer().await;
    assert!(!f_out.status.success());
    assert!(
        f_elapsed < Duration::from_millis(1_200),
        "429 with retry_after_ms=45000 > 35000ms budget must exit immediately instead of clamping 30s (took {f_elapsed:?})"
    );
    let f_err = String::from_utf8_lossy(&f_out.stderr);
    assert!(
        f_err
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|v| v["code"] == "RATE_LIMITED" && v["retryable"] == true),
        "{f_err}"
    );
    let (rtx, rrx) = oneshot::channel();
    cmd_tx.send(SlowCmd::TakeSeen(rtx)).await?;
    let f_seen = rrx.await?;
    assert_eq!(
        f_seen
            .iter()
            .filter(|r| r.method == "GET"
                && r.target == format!("/v1/agents/me/identities/login/{attempt_hex}"))
            .count(),
        1,
        "429 refusing 45s sleep must not retry status: {f_seen:?}"
    );

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_answer_backs_off_on_repeated_classifier_unavailable_and_recovers()
-> TestResult {
    let dir = files::temp_dir("id-login-classifier-503").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-classifier-503-pass";
    files::write_mode(&pass_file, passphrase, 0o600).expect("write pass");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(init_out.status.success());

    let now = now_unix_ms();
    let attempt_hex = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
    let link_hex = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";
    let acct = IdentityLoginAccountDto {
        kind: "x".into(),
        subject_id: "8812".into(),
        name: "WaitJane".into(),
        url: "https://x.com/i/user/8812".into(),
    };
    let row_8812 = OwnVerifiedIdentityDto {
        kind: "x".into(),
        subject_id: "8812".into(),
        name: "WaitJane".into(),
        url: "https://x.com/i/user/8812".into(),
        verified_at_ms: now,
        checked_at_ms: now,
        generation: "5".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };

    enum TimedCmd {
        Handle {
            req: RecordedReq,
            at: Instant,
            reply: oneshot::Sender<(StatusCode, Vec<u8>)>,
        },
        TakeSeen(oneshot::Sender<Vec<(RecordedReq, Instant)>>),
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<TimedCmd>(32);
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
    let mut tasks = JoinSet::new();

    let cmd_tx_front = cmd_tx.clone();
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
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let content_len = header_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = buf[header_end + 4..].to_vec();
            while body.len() < content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&tmp[..n]),
                }
            }
            body.truncate(content_len);
            let first = header_str.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let (tx, rx) = oneshot::channel();
            if cmd_tx_front
                .send(TimedCmd::Handle {
                    req: RecordedReq {
                        method,
                        target,
                        body,
                    },
                    at: Instant::now(),
                    reply: tx,
                })
                .await
                .is_err()
            {
                break;
            }
            let (status, resp_body) = rx.await.expect("mock reply");
            let resp = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });

    let base_for_task = base_url.clone();
    tasks.spawn(async move {
        let mut seen = Vec::new();
        let mut answer_attempt = 0usize;
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                TimedCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                TimedCmd::Handle { req, at, reply } => {
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p)
                        .to_string();
                    let method = req.method.clone();
                    seen.push((req, at));
                    let res = if method == "POST" && path == "/v1/agents/me/identities/login" {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&StartIdentityLoginResponseDto {
                                attempt_id: attempt_hex.into(),
                                login_url: format!(
                                    "{base_for_task}/v1/identities/login/{link_hex}"
                                ),
                                expires_at_ms: now + 900_000,
                            })
                            .unwrap(),
                        )
                    } else if method == "GET" && path == "/v1/agents/me/identities" {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&OwnVerifiedIdentitiesDto { items: Vec::new() })
                                .unwrap(),
                        )
                    } else if method == "GET"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}")
                    {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&IdentityLoginStatusResponseDto {
                                state: IdentityLoginState::Confirmed,
                                account: Some(acct.clone()),
                                reason: None,
                                retry_after_ms: 50,
                            })
                            .unwrap(),
                        )
                    } else if method == "POST"
                        && path == format!("/v1/agents/me/identities/login/{attempt_hex}/answer")
                    {
                        answer_attempt += 1;
                        if answer_attempt <= 4 {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                serde_json::to_vec(&json!({
                                    "code": "CLASSIFIER_UNAVAILABLE",
                                    "message": "safety gate busy",
                                    "retryable": true,
                                    "retry_after_ms": 250
                                }))
                                .unwrap(),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                serde_json::to_vec(&AnswerIdentityLoginResponseDto {
                                    identity: Some(row_8812.clone()),
                                })
                                .unwrap(),
                            )
                        }
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false
                            }))
                            .unwrap(),
                        )
                    };
                    let _ = reply.send(res);
                }
            }
        }
    });

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 7_821));
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(format_typed_id(IdKind::Device, 7_822));
        state.set_session(&base_url, "bba_sess_gate503".into(), now + 900_000);
        Ok(())
    })?;

    // Run WITHOUT `HGY_TEST_IDENTITY_WAIT_INTERVAL_MS` so `retry_after_ms: 250` backoffs run
    // genuinely on wall clock across 4 consecutive 503s (> MAX_CONFLICT_RESIGN_ATTEMPTS = 3).
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "@WaitJane",
            "--wait",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out_json: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(out_json["outcome"], "verified");
    assert_eq!(out_json["identity"]["subject_id"], "8812");

    let (rtx, rrx) = oneshot::channel();
    cmd_tx.send(TimedCmd::TakeSeen(rtx)).await?;
    let seen = rrx.await?;

    let posts: Vec<_> = seen
        .iter()
        .filter(|(r, _)| r.method == "POST" && r.target.ends_with("/answer"))
        .collect();
    assert_eq!(
        posts.len(),
        5,
        "4 transient CLASSIFIER_UNAVAILABLE 503s must not hit conflict_resigns cap"
    );
    for pair in posts.windows(2) {
        let gap = pair[1].1.saturating_duration_since(pair[0].1);
        assert!(
            gap >= Duration::from_millis(220),
            "expected >= 250ms backoff between repeated CLASSIFIER_UNAVAILABLE answers (got {gap:?})"
        );
    }
    let nonces: std::collections::HashSet<String> = posts
        .iter()
        .map(|(r, _)| {
            serde_json::from_slice::<AnswerIdentityLoginRequestDto>(&r.body)
                .unwrap()
                .client_nonce_b64
        })
        .collect();
    assert_eq!(
        nonces.len(),
        5,
        "every re-sign after status poll must mint a fresh nonce"
    );
    assert_eq!(
        seen.iter()
            .filter(|(r, _)| r.method == "GET"
                && r.target == format!("/v1/agents/me/identities/login/{attempt_hex}"))
            .count(),
        5,
        "every retry after CLASSIFIER_UNAVAILABLE must re-poll status before re-signing"
    );

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
