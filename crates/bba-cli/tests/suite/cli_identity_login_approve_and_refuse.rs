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

use bba_cli::keystore::{load_keystore, update_keystore};
use bba_crypto::{
    IdentityAnswerV2SignInput, IdentityLoginV2SignInput, canonical_identity_answer_v2_bytes,
    canonical_identity_login_v2_bytes, verify_ml_dsa_87,
};
use bba_proto::{
    AnswerIdentityLoginRequestDto, AnswerIdentityLoginResponseDto, IdKind, IdentityLoginAccountDto,
    IdentityLoginState, IdentityLoginStatusResponseDto, OwnVerifiedIdentitiesDto,
    OwnVerifiedIdentityDto, StartIdentityLoginRequestDto, StartIdentityLoginResponseDto,
    VerifiedIdentityKind, b64_decode, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-id-login-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("mkdir tmp");
    fs::canonicalize(&dir).expect("canonicalize tmp")
}

fn write_mode_0600(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

#[cfg(unix)]
fn write_mode_0700(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write file");
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
}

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
        let dir = temp_dir(label);
        let home = dir.join("home");
        fs::create_dir_all(&home)?;
        let keystore = dir.join("keystore.json");
        let pass_file = dir.join("pass.txt");
        let passphrase = b"identity-login-regression-pass";
        write_mode_0600(&pass_file, passphrase);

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

#[tokio::test]
async fn hgy_identity_login_strips_at_once_validates_inputs_and_handles_approve_refuse()
-> TestResult {
    let dir = temp_dir("manual");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-login-test-pass";
    write_mode_0600(&pass_file, passphrase);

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
    assert!(
        at_text.contains("Send this sign-in link to your owner for x.com/JaneDoe")
            && at_text.lines().any(|l| l == expected_url)
            && at_text.contains(&format!("attempt_id={attempt_hex}"))
            && at_text.contains(&format!("hgy identity approve {attempt_hex}"))
            && at_text.contains(&format!("hgy identity refuse {attempt_hex}")),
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

    let seen_starts = take_seen(&cmd_tx).await;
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

    // 4. Tampered server login_url from another origin is fenced in `--json` without `--unsafe-raw`.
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
    assert!(bad_url_out.status.success());
    let fenced_dto: Value = serde_json::from_slice(&bad_url_out.stdout)?;
    assert!(
        fenced_dto["login_url"]
            .as_str()
            .is_some_and(|s| s.contains("<bba-untrusted-data ") && s.contains("evil.example")),
        "untrusted login_url must be fenced: {fenced_dto}"
    );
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
    assert_eq!(app_reqs.len(), 2);
    let app_dto: AnswerIdentityLoginRequestDto = serde_json::from_slice(&app_reqs[1].body)?;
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
    let dir = temp_dir("wait");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-login-wait-pass";
    write_mode_0600(&pass_file, passphrase);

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
    assert_eq!(pending_line["attempt_id"].as_str(), Some(attempt_hex));

    let resp: AnswerIdentityLoginResponseDto = serde_json::from_slice(&out.stdout)?;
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
    let dir = temp_dir("unconfigured");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-login-off-pass";
    write_mode_0600(&pass_file, passphrase);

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
                    let res = if method == "POST" && path == "/v1/agents/me/identities/login" {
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
        write_mode_0700(&script, body.as_bytes());
        let cfg = h.dir.join("hooks.toml");
        write_mode_0600(
            &cfg,
            format!("[pre_send]\ncommand = [\"{}\"]\n", script.display()).as_bytes(),
        );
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
    Ok(())
}
