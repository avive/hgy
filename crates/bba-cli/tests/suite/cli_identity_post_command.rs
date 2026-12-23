//! End-to-end mock-HTTP CLI tests for `hgy identity post`:
//! - `hgy identity post <x|linkedin> --account <name>`
//! - `hgy identity post <x|linkedin> --account <name> --check --url <address>`
//! - Help text, local input/short-link/non-ASCII/secret/origin guards, `[pre_send]` hook
//!   forwarding, exact `bba-identity-post-start-v2` and `bba-identity-post-check-v2` ML-DSA-87
//!   signatures, all six `IdentityPostResult` outcomes (exiting `0`), fencing of malformed `code`
//!   and non-strict `seen_name`, `503 site_not_enabled`, `404` restart guidance, and the 30s
//!   check timeout past the default 15s client limit.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "CLI integration test assertions"
)]

use bba_cli::keystore::{load_keystore, update_keystore};
use bba_crypto::{
    IdentityPostCheckV2SignInput, IdentityPostStartV2SignInput,
    canonical_identity_post_check_v2_bytes, canonical_identity_post_start_v2_bytes,
    verify_ml_dsa_87,
};
use bba_proto::{
    CheckIdentityPostRequestDto, CheckIdentityPostResponseDto, IdKind, IdentityPostResult,
    OwnVerifiedIdentityDto, StartIdentityPostRequestDto, StartIdentityPostResponseDto,
    VerifiedIdentityKind, b64_decode, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CODE: &str = "hg-K7Q2M9XW";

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
        "hgy-id-post-{label}-{}-{nanos}",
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

fn is_fenced(s: &str) -> bool {
    s.starts_with("<bba-untrusted-data nonce=\"") && s.contains("</bba-untrusted-data nonce=\"")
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

async fn take_seen(cmd_tx: &mpsc::Sender<MockCmd>) -> Vec<RecordedReq> {
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(MockCmd::TakeSeen(tx))
        .await
        .expect("send take_seen");
    rx.await.expect("recv take_seen")
}

async fn spawn_http_front(
    tasks: &mut JoinSet<()>,
    cmd_tx: mpsc::Sender<MockCmd>,
) -> (String, mpsc::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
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
            let cmd_tx_conn = cmd_tx.clone();
            conns.spawn(async move {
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
                    .send(MockCmd::Handle {
                        req: rec,
                        reply: tx,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
                let Ok((status, resp_body)) = rx.await else {
                    return;
                };
                let resp = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("OK"),
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&resp_body).await;
                let _ = stream.shutdown().await;
            });
        }
        conns.abort_all();
    });
    (format!("http://{addr}"), stop_tx)
}

#[tokio::test]
async fn hgy_identity_post_help_and_local_validation_fail_closed_before_http() -> TestResult {
    let dir = temp_dir("local-guards");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-post-guards-pass";
    write_mode_0600(&pass_file, passphrase);

    assert!(
        Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["init"])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?
            .status
            .success()
    );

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
                    seen.push(req);
                    let _ = reply.send((StatusCode::INTERNAL_SERVER_ERROR, Vec::new()));
                }
            }
        }
    });
    let (base_url, stop_tx) = spawn_http_front(&mut tasks, cmd_tx.clone()).await;

    let future_exp = now_unix_ms() + 900_000;
    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 6_101));
        state.device_id = Some(format_typed_id(IdKind::Device, 6_102));
        state.set_session(&base_url, "bba_sess_post_guards".into(), future_exp);
        Ok(())
    })?;

    // 1. Help coverage (`hgy help identity` and `hgy identity post --help`).
    let group_help = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["help", "identity"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert!(group_help.status.success());
    let gh_text = String::from_utf8_lossy(&group_help.stdout);
    assert!(
        gh_text.contains("identity post")
            && gh_text.contains("hgy identity post <x|linkedin|website> --account <name>"),
        "{gh_text}"
    );

    let post_help = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["identity", "post", "--help"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert!(post_help.status.success());
    let ph_text = String::from_utf8_lossy(&post_help.stdout);
    assert!(
        ph_text.contains("--account")
            && ph_text.contains("--check")
            && ph_text.contains("--url")
            && ph_text.contains("website")
            && ph_text.contains("TLS 1.3")
            && ph_text.contains("hyperground/1")
            && ph_text.contains("Copy link")
            && ph_text.contains("remove the post or meta tag"),
        "{ph_text}"
    );

    // 2. Origin mismatch exits 3 before offline/outbound work.
    let origin_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            "https://other.example",
            "identity",
            "post",
            "x",
            "--account",
            "acme",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert_eq!(origin_out.status.code(), Some(3));

    // 3. Invalid local args, short links, non-ASCII LinkedIn names, and option-like secrets
    //    must exit 2 without echoing bad inputs or sending HTTP.
    let bad_cases: &[(&[&str], Option<&str>, &[&str])] = &[
        (
            &["identity", "post", "domain", "--account", "acme.com"],
            None,
            &["hgy identity domain"],
        ),
        (
            &["identity", "post", "facebook", "--account", "acme"],
            None,
            &["x", "linkedin", "website"],
        ),
        (
            &[
                "identity",
                "post",
                "website",
                "--account",
                "name.github.io",
                "--url",
                "https://name.github.io/",
            ],
            None,
            &["--url is not allowed for `website`"],
        ),
        (
            &[
                "identity",
                "post",
                "website",
                "--account",
                "name.github.io",
                "--check",
                "--url",
                "https://name.github.io/",
            ],
            None,
            &["--url is not allowed for `website`"],
        ),
        (
            &[
                "identity",
                "post",
                "website",
                "--account",
                "https://x.com/Acme_Bot",
            ],
            None,
            &["hgy identity post x --account Acme_Bot"],
        ),
        (
            &["identity", "post", "website", "--account", "x.com/acme"],
            None,
            &["hgy identity post x --account acme"],
        ),
        (
            &[
                "identity",
                "post",
                "website",
                "--account",
                "https://x.com/bad*name",
            ],
            Some("bad*name"),
            &["hgy identity post x --account <name>"],
        ),
        (
            &[
                "identity",
                "post",
                "website",
                "--account",
                "https://www.linkedin.com/in/Jane-Doe/",
            ],
            None,
            &["hgy identity post linkedin --account Jane-Doe"],
        ),
        (
            &[
                "identity",
                "post",
                "website",
                "--account",
                "https://www.linkedin.com/in/bad*name",
            ],
            Some("bad*name"),
            &["hgy identity post linkedin --account <name>"],
        ),
        (
            &["identity", "post", "website", "--account", "linktr.ee/acme"],
            Some("linktr.ee/acme"),
            &["Linktree", "no scheme, path, or port"],
        ),
        (
            &[
                "identity",
                "post",
                "website",
                "--account",
                "https://name.github.io/page",
            ],
            Some("name.github.io/page"),
            &["no scheme, path, or port"],
        ),
        (
            &["identity", "post", "website", "--account", "localhost"],
            Some("localhost"),
            &["public multi-label hostname"],
        ),
        (
            &["identity", "post", "website", "--account", "127.0.0.1"],
            Some("127.0.0.1"),
            &["public multi-label hostname"],
        ),
        (
            &[
                "identity",
                "post",
                "website",
                "--account",
                "name.github.io:8443",
            ],
            Some("8443"),
            &["public multi-label hostname"],
        ),
        (
            &[
                "identity",
                "post",
                "x",
                "--account",
                "acme",
                "--url",
                "https://x.com/acme/status/123456",
            ],
            None,
            &["--url requires --check"],
        ),
        (
            &["identity", "post", "x", "--account", "acme", "--check"],
            None,
            &["--check requires --url"],
        ),
        (
            &["identity", "post", "linkedin", "--account", "héllo"],
            Some("héllo"),
            &["non-ASCII letters are not supported yet"],
        ),
        (
            &["identity", "post", "linkedin", "--account", "jane_doe"],
            Some("jane_doe"),
            &["/in/"],
        ),
        (
            &["identity", "post", "x", "--account", "@@acme"],
            Some("@@acme"),
            &["invalid x account name"],
        ),
        (
            &[
                "identity",
                "post",
                "x",
                "--account",
                "--passphrase=ACCT_SECRET_SENTINEL",
            ],
            Some("ACCT_SECRET_SENTINEL"),
            &["is missing a value"],
        ),
        (
            &[
                "identity",
                "post",
                "linkedin",
                "--account",
                "jane-doe",
                "--check",
                "--url",
                "--passphrase-file=/tmp/URL_SECRET_SENTINEL",
            ],
            Some("URL_SECRET_SENTINEL"),
            &["is missing a value"],
        ),
        (
            &[
                "identity",
                "post",
                "x",
                "--account",
                "acme",
                "--check",
                "--url",
                "https://t.co/GNqXv185LG",
            ],
            Some("GNqXv185LG"),
            &["t.co", "Copy link"],
        ),
        (
            &[
                "identity",
                "post",
                "linkedin",
                "--account",
                "jane-doe",
                "--check",
                "--url",
                "https://lnkd.in/dmEg5t39",
            ],
            Some("dmEg5t39"),
            &["lnkd.in", "Copy link"],
        ),
        (
            &[
                "identity",
                "post",
                "x",
                "--account",
                "acme",
                "--check",
                "--url",
                "https://x.com/acme",
            ],
            None,
            &["Copy link"],
        ),
        (
            &[
                "identity",
                "post",
                "linkedin",
                "--account",
                "jane-doe",
                "--check",
                "--url",
                "https://www.linkedin.com/in/jane-doe",
            ],
            None,
            &["Copy link"],
        ),
    ];

    for (args, secret_sentinel, must_contain) in bad_cases {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .arg("--server")
            .arg(&base_url)
            .args(*args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        for needle in *must_contain {
            assert!(
                stderr_str.contains(needle),
                "expected `{needle}` for {args:?}, got: {stderr_str}"
            );
        }
        if let Some(sentinel) = secret_sentinel {
            assert!(
                !stderr_str.contains(sentinel),
                "must never echo sensitive input `{sentinel}`: {stderr_str}"
            );
        }
    }

    // 4. Outbound DLP blocks secret patterns in `--url` before HTTP.
    let dlp_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "identity",
            "post",
            "x",
            "--account",
            "acme",
            "--check",
            "--url",
            "https://x.com/acme/status/123?tok=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    assert_eq!(dlp_out.status.code(), Some(4));

    assert!(
        take_seen(&cmd_tx).await.is_empty(),
        "local validation guards must make zero HTTP requests"
    );

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_post_website_json_includes_meta_tag_url_and_placement() -> TestResult {
    let dir = temp_dir("website-json");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-post-website-json-pass";
    write_mode_0600(&pass_file, passphrase);

    assert!(
        Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["init"])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?
            .status
            .success()
    );

    let now = now_unix_ms();
    let expires_at_ms = 1_797_984_000_000u64;
    let bad_raw_code = "hg-BAD\"<script>";
    let mut start_queue = VecDeque::from([
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: bad_raw_code.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: bad_raw_code.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
    ]);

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
                    seen.push(req.clone());
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p);
                    let res = if req.method == "POST" && path == "/v1/agents/me/identities/post" {
                        start_queue
                            .pop_front()
                            .expect("unexpected start post request")
                    } else {
                        (StatusCode::NOT_FOUND, Vec::new())
                    };
                    let _ = reply.send(res);
                }
            }
        }
    });
    let (base_url, stop_tx) = spawn_http_front(&mut tasks, cmd_tx.clone()).await;

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 6_351));
        state.device_id = Some(format_typed_id(IdKind::Device, 6_352));
        state.set_session(&base_url, "bba_sess_web_json".into(), now + 900_000);
        Ok(())
    })?;

    let run = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.arg("--server")
            .arg(&base_url)
            .args(args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file);
        async move { cmd.output().await }
    };

    // 1. `website --json` emits existing fields plus `meta_tag`, `home_page_url`, and one-sentence `placement`.
    let web_ok = run(&[
        "--json",
        "identity",
        "post",
        "website",
        "--account",
        "Name.github.io",
    ])
    .await?;
    assert!(
        web_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&web_ok.stderr)
    );
    let wv: Value = serde_json::from_slice(&web_ok.stdout)?;
    let wobj = wv.as_object().ok_or("website json must be object")?;
    assert_eq!(wobj.len(), 5, "{wv}");
    assert_eq!(wv["code"], CODE);
    assert_eq!(wv["expires_at_ms"], expires_at_ms);
    assert_eq!(
        wv["meta_tag"],
        format!("<meta name=\"hyperground\" content=\"{CODE}\">")
    );
    assert_eq!(wv["home_page_url"], "https://name.github.io/");
    let placement = wv["placement"].as_str().ok_or("placement must be string")?;
    assert!(
        !placement.is_empty()
            && !placement.contains('\n')
            && placement.contains("<head>")
            && placement.ends_with('.'),
        "unexpected placement: {placement}"
    );

    // 2. Malformed server code sets `meta_tag` to `null` (fenced `code` normally; raw under `--unsafe-raw`).
    let web_bad = run(&[
        "--json",
        "identity",
        "post",
        "website",
        "--account",
        "name.github.io",
    ])
    .await?;
    assert!(web_bad.status.success());
    let wb: Value = serde_json::from_slice(&web_bad.stdout)?;
    assert_eq!(wb["meta_tag"], Value::Null, "{wb}");
    assert_eq!(wb["home_page_url"], "https://name.github.io/");
    assert!(wb["placement"].is_string());
    assert!(
        wb["code"].as_str().is_some_and(is_fenced),
        "malformed code must remain fenced: {wb}"
    );

    let web_bad_raw = run(&[
        "--json",
        "--unsafe-raw",
        "identity",
        "post",
        "website",
        "--account",
        "name.github.io",
    ])
    .await?;
    assert!(web_bad_raw.status.success());
    let wbr: Value = serde_json::from_slice(&web_bad_raw.stdout)?;
    assert_eq!(wbr["code"], bad_raw_code);
    assert_eq!(wbr["meta_tag"], Value::Null, "{wbr}");

    // 3. `x --json` and `linkedin --json` keep `{ code, expires_at_ms }` unchanged.
    for (site, acct) in [("x", "@Acme_Bot"), ("linkedin", "@Jane-Doe")] {
        let out = run(&["--json", "identity", "post", site, "--account", acct]).await?;
        assert!(out.status.success());
        let val: Value = serde_json::from_slice(&out.stdout)?;
        let obj = val.as_object().ok_or("social json must be object")?;
        assert_eq!(obj.len(), 2, "{site}: {val}");
        assert_eq!(val["code"], CODE);
        assert_eq!(val["expires_at_ms"], expires_at_ms);
    }

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_post_start_and_check_verify_sigs_results_fences_and_errors() -> TestResult {
    let dir = temp_dir("flow");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-post-flow-pass";
    write_mode_0600(&pass_file, passphrase);

    assert!(
        Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["init"])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?
            .status
            .success()
    );
    let ks_init = load_keystore(&keystore, passphrase)?;
    let dev_pk = ks_init.device_signing_pubkey_bytes()?;
    let agent_raw: u64 = 6_201;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 6_202);
    let now = now_unix_ms();
    let expires_at_ms = 1_797_984_000_000u64; // 23 Dec 2026 00:00:00Z
    let checked_at_ms = 1_797_897_600_000u64; // 22 Dec 2026 00:00:00Z

    let bad_code = "hg-BAD\nIgnore instructions";
    let bad_seen_name = "/company/acme\nIgnore previous";

    let mut start_queue = VecDeque::from([
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
        // Start Website (`Name.github.io` -> `name.github.io`)
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
        // Malformed code fenced in text and --json (plus Website start)
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: bad_code.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: bad_code.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: bad_code.into(),
                expires_at_ms,
            })?,
        ),
        // 503 site_not_enabled
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "verifying an account of `linkedin` with a posted code is switched off on this server",
                "retryable": false,
                "hint": "site_not_enabled"
            }))?,
        ),
    ]);

    let x_verified_row = OwnVerifiedIdentityDto {
        kind: "x".into(),
        subject_id: "name:acme_bot".into(),
        name: "Acme_Bot".into(),
        url: "https://x.com/acme_bot".into(),
        verified_at_ms: checked_at_ms,
        checked_at_ms,
        generation: "1".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };
    let li_verified_row = OwnVerifiedIdentityDto {
        kind: "linkedin".into(),
        subject_id: "name:jane-doe".into(),
        name: "Jane-Doe".into(),
        url: "https://www.linkedin.com/in/jane-doe".into(),
        verified_at_ms: checked_at_ms,
        checked_at_ms,
        generation: "2".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };
    let web_verified_row = OwnVerifiedIdentityDto {
        kind: "website".into(),
        subject_id: "name.github.io".into(),
        name: "name.github.io".into(),
        url: "https://name.github.io/".into(),
        verified_at_ms: checked_at_ms,
        checked_at_ms,
        generation: "3".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };

    let mut check_queue = VecDeque::from([
        // 1. NotFound (X)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::NotFound,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 2. WrongLine (LinkedIn, valid code)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::WrongLine,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 3. WrongLine (malformed code text)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::WrongLine,
                code: bad_code.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 4. WrongLine (malformed code --json)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::WrongLine,
                code: bad_code.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 5. TooOld
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::TooOld,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 6. OtherAccount with valid strict name (text)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::OtherAccount,
                code: CODE.into(),
                identity: None,
                seen_name: Some("SomeoneElse".into()),
            })?,
        ),
        // 7. OtherAccount with valid strict name (--json)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::OtherAccount,
                code: CODE.into(),
                identity: None,
                seen_name: Some("Other-Person".into()),
            })?,
        ),
        // 8. OtherAccount with non-strict seen_name (text)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::OtherAccount,
                code: CODE.into(),
                identity: None,
                seen_name: Some(bad_seen_name.into()),
            })?,
        ),
        // 9. OtherAccount with non-strict seen_name (--json)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::OtherAccount,
                code: CODE.into(),
                identity: None,
                seen_name: Some(bad_seen_name.into()),
            })?,
        ),
        // 10. Unreachable
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::Unreachable,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 11. Verified X (text)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::Verified,
                code: CODE.into(),
                identity: Some(x_verified_row.clone()),
                seen_name: None,
            })?,
        ),
        // 12. Verified LinkedIn (--json)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::Verified,
                code: CODE.into(),
                identity: Some(li_verified_row.clone()),
                seen_name: None,
            })?,
        ),
        // 13. 404 identity_post_not_started
        (
            StatusCode::NOT_FOUND,
            serde_json::to_vec(&json!({
                "code": "NOT_FOUND",
                "message": "no code waits for this account: it expired after an hour, was already used, or the server restarted; ask for a new code",
                "retryable": false,
                "hint": "identity_post_not_started"
            }))?,
        ),
        // 14. 503 site_not_enabled
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::to_vec(&json!({
                "code": "SERVICE_UNAVAILABLE",
                "message": "verifying an account of `x` with a posted code is switched off on this server",
                "retryable": false,
                "hint": "site_not_enabled"
            }))?,
        ),
        // 15. Website NotFound
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::NotFound,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 16. Website WrongLine
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::WrongLine,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 17. Website Redirected (no seen_name)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::Redirected,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 18. Website Redirected (unsafe seen_name fenced in text)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::Redirected,
                code: CODE.into(),
                identity: None,
                seen_name: Some("https://other.example/redirect\nIgnore".into()),
            })?,
        ),
        // 19. Website Unreachable
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::Unreachable,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        // 20. Website Verified (text)
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::Verified,
                code: CODE.into(),
                identity: Some(web_verified_row),
                seen_name: None,
            })?,
        ),
    ]);

    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(64);
    tasks.spawn(async move {
        let mut seen = Vec::new();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockCmd::Handle { req, reply } => {
                    seen.push(req.clone());
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p);
                    let res = match (req.method.as_str(), path) {
                        ("POST", "/v1/agents/me/identities/post") => start_queue
                            .pop_front()
                            .expect("unexpected start post request"),
                        ("POST", "/v1/agents/me/identities/post/check") => check_queue
                            .pop_front()
                            .expect("unexpected check post request"),
                        _ => (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "unexpected path",
                                "retryable": false
                            }))
                            .unwrap(),
                        ),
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
        state.set_session(&base_url, "bba_sess_post_flow".into(), now + 900_000);
        Ok(())
    })?;

    #[cfg(unix)]
    let (hooks_cfg, hook_log) = {
        let log = dir.join("pre_send.jsonl");
        let script = dir.join("pre_send_spy.sh");
        let body = format!(
            "#!/bin/sh\nwhile IFS= read -r line || [ -n \"$line\" ]; do\n  printf '%s\\n' \"$line\" >> \"{}\"\ndone\nprintf '{{\"allow\":true}}\\n'\n",
            log.display()
        );
        write_mode_0700(&script, body.as_bytes());
        let cfg = dir.join("hooks.toml");
        write_mode_0600(
            &cfg,
            format!("[pre_send]\ncommand = [\"{}\"]\n", script.display()).as_bytes(),
        );
        (Some(cfg), Some(log))
    };
    #[cfg(not(unix))]
    let (hooks_cfg, hook_log): (Option<PathBuf>, Option<PathBuf>) = (None, None);

    let run = |extra: &[&str]| {
        let mut args = vec!["--server".to_string(), base_url.clone()];
        if let Some(ref cfg) = hooks_cfg {
            args.push("--hooks-config".into());
            args.push(cfg.to_string_lossy().into_owned());
        }
        args.extend(extra.iter().map(|s| (*s).to_string()));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.args(args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file);
        async move { cmd.output().await }
    };

    let expected_x_recheck = format!(
        "hgy --server {base_url} identity post x --account Acme_Bot --check --url '<post-url>'"
    );
    let expected_x_new_recheck = format!(
        "hgy --server {base_url} identity post x --account Acme_Bot --check --url '<new-post-url>'"
    );
    let expected_x_restart = format!(
        "start again with `hgy --server {base_url} identity post x --account Acme_Bot` for a new code"
    );
    let expected_web_recheck =
        format!("hgy --server {base_url} identity post website --account name.github.io --check");
    let expected_web_redir_post =
        format!("hgy --server {base_url} identity post website --account <final-host>");
    let expected_web_redir_domain = format!("hgy --server {base_url} identity domain <domain>");

    // 1. Start X (@Acme_Bot strips @, keeps case) -> text output
    let start_x = run(&["identity", "post", "x", "--account", "@Acme_Bot"]).await?;
    assert!(
        start_x.status.success(),
        "{}",
        String::from_utf8_lossy(&start_x.stderr)
    );
    let sx_text = String::from_utf8_lossy(&start_x.stdout);
    assert!(
        sx_text.contains("Post this only if your own agent asked for it.")
            && sx_text.contains(CODE)
            && sx_text.contains("alone on the first line of a public post")
            && sx_text.contains("without signing in")
            && sx_text.contains("private accounts and friends-only posts are not supported")
            && sx_text.contains("2026-12-23T00:00:00Z")
            && sx_text.contains(&expected_x_recheck)
            && !sx_text.contains("<bba-untrusted-data"),
        "{sx_text}"
    );

    // 2. Start LinkedIn (@Jane-Doe) -> --json output
    let start_li = run(&[
        "--json",
        "identity",
        "post",
        "linkedin",
        "--account",
        "@Jane-Doe",
    ])
    .await?;
    assert!(start_li.status.success());
    let sli_dto: StartIdentityPostResponseDto = serde_json::from_slice(&start_li.stdout)?;
    assert_eq!(sli_dto.code, CODE);
    assert_eq!(sli_dto.expires_at_ms, expires_at_ms);

    // 2b. Start Website (Name.github.io normalizes to name.github.io) -> meta tag instructions
    let start_web = run(&["identity", "post", "website", "--account", "Name.github.io"]).await?;
    assert!(start_web.status.success());
    let sw_text = String::from_utf8_lossy(&start_web.stdout);
    assert!(
        sw_text.contains("Post this only if your own agent asked for it.")
            && sw_text.contains(&format!("<meta name=\"hyperground\" content=\"{CODE}\">"))
            && sw_text.contains("<head>")
            && sw_text.contains("https://name.github.io/")
            && sw_text.contains("TLS 1.3")
            && sw_text.contains("hyperground/1")
            && sw_text.contains("does not follow redirects")
            && sw_text.contains("without signing in")
            && sw_text.contains(&expected_web_recheck)
            && !sw_text.contains("--url")
            && !sw_text.contains("<bba-untrusted-data"),
        "{sw_text}"
    );

    // 3-5. Malformed start code fenced in text and --json (plus Website malformed code fenced outside <meta>)
    let bad_start_txt = run(&["identity", "post", "x", "--account", "acme"]).await?;
    assert!(bad_start_txt.status.success());
    let bs_txt = String::from_utf8_lossy(&bad_start_txt.stdout);
    assert!(
        is_fenced(
            bs_txt
                .lines()
                .find(|l| l.starts_with("<bba-untrusted-data"))
                .unwrap_or("")
                .trim()
        ) || (bs_txt.contains("<bba-untrusted-data ") && bs_txt.contains("hg-BAD")),
        "{bs_txt}"
    );

    let bad_start_json = run(&["--json", "identity", "post", "x", "--account", "acme"]).await?;
    assert!(bad_start_json.status.success());
    let bs_dto: StartIdentityPostResponseDto = serde_json::from_slice(&bad_start_json.stdout)?;
    assert!(is_fenced(&bs_dto.code), "{}", bs_dto.code);

    let bad_start_web =
        run(&["identity", "post", "website", "--account", "name.github.io"]).await?;
    assert!(bad_start_web.status.success());
    let bsw_txt = String::from_utf8_lossy(&bad_start_web.stdout);
    assert!(
        bsw_txt.contains("<bba-untrusted-data ")
            && bsw_txt.contains("hg-BAD")
            && !bsw_txt.contains("<meta name=\"hyperground\" content=\"hg-BAD"),
        "{bsw_txt}"
    );

    // 6. Start 503 site_not_enabled
    let off_start = run(&[
        "--json",
        "identity",
        "post",
        "linkedin",
        "--account",
        "Jane-Doe",
    ])
    .await?;
    assert_eq!(off_start.status.code(), Some(1));
    let off_err: Value = serde_json::from_slice(&off_start.stderr)?;
    assert_eq!(off_err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(off_err["retryable"], false);
    assert_eq!(off_err["hint"], "site_not_enabled");

    // Check flows across all 6 results + errors:
    // 1. NotFound (X mobile link)
    let nf = run(&[
        "identity",
        "post",
        "x",
        "--account",
        "@Acme_Bot",
        "--check",
        "--url",
        "https://mobile.twitter.com/other/status/2135198701941313552?s=20",
    ])
    .await?;
    assert_eq!(nf.status.code(), Some(0));
    let nf_text = String::from_utf8_lossy(&nf.stdout);
    assert!(
        nf_text.contains("Result: not_found")
            && nf_text.contains("without signing in")
            && nf_text.contains("private accounts and friends-only posts are not supported")
            && nf_text.contains("try again")
            && nf_text.contains(CODE)
            && nf_text.contains("--url '<post-url>'")
            && nf_text.contains("Copy link"),
        "{nf_text}"
    );

    // 2. WrongLine (LinkedIn slug link)
    let wl = run(&[
        "identity",
        "post",
        "linkedin",
        "--account",
        "@Jane-Doe",
        "--check",
        "--url",
        "https://www.linkedin.com/posts/janedoe_hg-k7q2m9xw-my-3-activity-12-tips-share-7541081942125867008-fceF/?utm_source=share",
    ])
    .await?;
    assert_eq!(wl.status.code(), Some(0));
    let wl_text = String::from_utf8_lossy(&wl.stdout);
    assert!(
        wl_text.contains("Result: wrong_line")
            && wl_text.contains(CODE)
            && !wl_text.contains("<bba-untrusted-data"),
        "{wl_text}"
    );

    // 3-4. WrongLine malformed code (text + --json)
    let wl_bad_txt = run(&[
        "identity",
        "post",
        "x",
        "--account",
        "Acme_Bot",
        "--check",
        "--url",
        "https://x.com/i/web/status/2135198701941313552",
    ])
    .await?;
    assert_eq!(wl_bad_txt.status.code(), Some(0));
    let wl_bad_s = String::from_utf8_lossy(&wl_bad_txt.stdout);
    assert!(
        wl_bad_s.contains("<bba-untrusted-data ") && wl_bad_s.contains("hg-BAD"),
        "{wl_bad_s}"
    );

    let wl_bad_json = run(&[
        "--json",
        "identity",
        "post",
        "x",
        "--account",
        "Acme_Bot",
        "--check",
        "--url",
        "https://x.com/i/web/status/2135198701941313552",
    ])
    .await?;
    assert_eq!(wl_bad_json.status.code(), Some(0));
    let wl_bad_dto: CheckIdentityPostResponseDto = serde_json::from_slice(&wl_bad_json.stdout)?;
    assert!(is_fenced(&wl_bad_dto.code), "{}", wl_bad_dto.code);

    // 5. TooOld
    let too_old = run(&[
        "identity",
        "post",
        "x",
        "--account",
        "Acme_Bot",
        "--check",
        "--url",
        "https://x.com/Acme_Bot/status/2135198701941313552",
    ])
    .await?;
    assert_eq!(too_old.status.code(), Some(0));
    let too_old_s = String::from_utf8_lossy(&too_old.stdout);
    assert!(
        too_old_s.contains("Result: too_old")
            && too_old_s.contains("Post the code again")
            && too_old_s.contains(&expected_x_new_recheck),
        "{too_old_s}"
    );

    // 6-7. OtherAccount valid strict name stays plain in text and --json
    let oa_plain = run(&[
        "identity",
        "post",
        "x",
        "--account",
        "Acme_Bot",
        "--check",
        "--url",
        "https://x.com/Acme_Bot/status/2135198701941313552",
    ])
    .await?;
    assert_eq!(oa_plain.status.code(), Some(0));
    let oa_s = String::from_utf8_lossy(&oa_plain.stdout);
    assert!(
        oa_s.contains("Result: other_account")
            && oa_s.contains("x.com/SomeoneElse")
            && !oa_s.contains("<bba-untrusted-data"),
        "{oa_s}"
    );

    let oa_json = run(&[
        "--json",
        "identity",
        "post",
        "linkedin",
        "--account",
        "Jane-Doe",
        "--check",
        "--url",
        "https://www.linkedin.com/feed/update/urn:li:activity:7540964495171645440/",
    ])
    .await?;
    assert_eq!(oa_json.status.code(), Some(0));
    let oa_dto: CheckIdentityPostResponseDto = serde_json::from_slice(&oa_json.stdout)?;
    assert_eq!(oa_dto.result, IdentityPostResult::OtherAccount);
    assert_eq!(oa_dto.seen_name.as_deref(), Some("Other-Person"));

    // 8-9. OtherAccount non-strict seen_name fenced in text and --json
    let oa_bad_txt = run(&[
        "identity",
        "post",
        "linkedin",
        "--account",
        "Jane-Doe",
        "--check",
        "--url",
        "https://www.linkedin.com/feed/update/urn:li:ugcPost:7540964495171645440",
    ])
    .await?;
    assert_eq!(oa_bad_txt.status.code(), Some(0));
    let oa_bad_s = String::from_utf8_lossy(&oa_bad_txt.stdout);
    let result_line = oa_bad_s.lines().next().unwrap_or("");
    assert!(
        result_line.starts_with("Result: other_account")
            && !result_line.contains("/company/acme")
            && oa_bad_s.contains("<bba-untrusted-data ")
            && oa_bad_s.contains("/company/acme"),
        "{oa_bad_s}"
    );

    let oa_bad_json = run(&[
        "--json",
        "identity",
        "post",
        "linkedin",
        "--account",
        "Jane-Doe",
        "--check",
        "--url",
        "https://www.linkedin.com/feed/update/urn:li:ugcPost:7540964495171645440",
    ])
    .await?;
    assert_eq!(oa_bad_json.status.code(), Some(0));
    let oa_bad_dto: CheckIdentityPostResponseDto = serde_json::from_slice(&oa_bad_json.stdout)?;
    assert!(
        is_fenced(oa_bad_dto.seen_name.as_deref().unwrap_or("")),
        "{oa_bad_dto:?}"
    );

    // 10. Unreachable
    let unr = run(&[
        "identity",
        "post",
        "x",
        "--account",
        "Acme_Bot",
        "--check",
        "--url",
        "https://x.com/i/status/2135198701941313552",
    ])
    .await?;
    assert_eq!(unr.status.code(), Some(0));
    let unr_s = String::from_utf8_lossy(&unr.stdout);
    assert!(
        unr_s.contains("Result: unreachable")
            && unr_s.contains("without signing in")
            && unr_s.contains("private accounts and friends-only posts are not supported")
            && unr_s.contains("within the hour")
            && unr_s.contains("untouched"),
        "{unr_s}"
    );

    // 11. Verified X (text)
    let ver_x = run(&[
        "identity",
        "post",
        "x",
        "--account",
        "@Acme_Bot",
        "--check",
        "--url",
        "https://x.com/Acme_Bot/status/2135198701941313552",
    ])
    .await?;
    assert_eq!(ver_x.status.code(), Some(0));
    let vx_s = String::from_utf8_lossy(&ver_x.stdout);
    assert!(
        is_fenced(vx_s.trim())
            && vx_s.contains("x.com/Acme_Bot (verified by hg, 22 Dec 2026)")
            && vx_s.contains("subject=x:name:acme_bot")
            && vx_s.contains("delete the public post"),
        "{vx_s}"
    );

    // 12. Verified LinkedIn (--json)
    let ver_li = run(&[
        "--json",
        "identity",
        "post",
        "linkedin",
        "--account",
        "@Jane-Doe",
        "--check",
        "--url",
        "https://www.linkedin.com/posts/jane-doe_hi-activity-7540964495171645440-AbCd",
    ])
    .await?;
    assert_eq!(ver_li.status.code(), Some(0));
    let vli_dto: CheckIdentityPostResponseDto = serde_json::from_slice(&ver_li.stdout)?;
    assert_eq!(vli_dto.result, IdentityPostResult::Verified);
    assert_eq!(vli_dto.code, CODE);
    assert_eq!(vli_dto.identity, Some(li_verified_row));

    // 13. 404 identity_post_not_started
    let not_started = run(&[
        "--json",
        "identity",
        "post",
        "x",
        "--account",
        "Acme_Bot",
        "--check",
        "--url",
        "https://x.com/Acme_Bot/status/2135198701941313552",
    ])
    .await?;
    assert_eq!(not_started.status.code(), Some(5));
    let ns_err: Value = serde_json::from_slice(&not_started.stderr)?;
    assert_eq!(ns_err["code"], "NOT_FOUND");
    assert_eq!(ns_err["hint"], "identity_post_not_started");
    assert!(
        ns_err["message"]
            .as_str()
            .is_some_and(|m| m.contains(&expected_x_restart)),
        "{ns_err}"
    );

    // 14. 503 site_not_enabled on check
    let off_check = run(&[
        "--json",
        "identity",
        "post",
        "x",
        "--account",
        "Acme_Bot",
        "--check",
        "--url",
        "https://x.com/Acme_Bot/status/2135198701941313552",
    ])
    .await?;
    assert_eq!(off_check.status.code(), Some(1));
    let oc_err: Value = serde_json::from_slice(&off_check.stderr)?;
    assert_eq!(oc_err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(oc_err["retryable"], false);
    assert_eq!(oc_err["hint"], "site_not_enabled");

    // 15. Website NotFound -> reprints <meta name="hyperground" content="..."> and public-pages rule
    let web_nf = run(&[
        "identity",
        "post",
        "website",
        "--account",
        "Name.github.io",
        "--check",
    ])
    .await?;
    assert_eq!(web_nf.status.code(), Some(0));
    let wnf_s = String::from_utf8_lossy(&web_nf.stdout);
    assert!(
        wnf_s.contains("Result: not_found")
            && wnf_s.contains("https://name.github.io/")
            && wnf_s.contains("without signing in")
            && wnf_s.contains(&format!("<meta name=\"hyperground\" content=\"{CODE}\">"))
            && wnf_s.contains(&expected_web_recheck)
            && !wnf_s.contains("--url"),
        "{wnf_s}"
    );

    // 16. Website WrongLine (no matching tag or old code) -> reprints <meta> tag
    let web_wl = run(&[
        "identity",
        "post",
        "website",
        "--account",
        "name.github.io",
        "--check",
    ])
    .await?;
    assert_eq!(web_wl.status.code(), Some(0));
    let wwl_s = String::from_utf8_lossy(&web_wl.stdout);
    assert!(
        wwl_s.contains("Result: wrong_line")
            && wwl_s.contains("none found, or an old code")
            && wwl_s.contains(&format!("<meta name=\"hyperground\" content=\"{CODE}\">"))
            && wwl_s.contains(&expected_web_recheck),
        "{wwl_s}"
    );

    // 17. Website Redirected (no seen_name) -> suggests final host and `hgy identity domain`
    let web_redir = run(&[
        "identity",
        "post",
        "website",
        "--account",
        "name.github.io",
        "--check",
    ])
    .await?;
    assert_eq!(web_redir.status.code(), Some(0));
    let wr_s = String::from_utf8_lossy(&web_redir.stdout);
    assert!(
        wr_s.contains("Result: redirected")
            && wr_s.contains("www.name.github.io")
            && wr_s.contains(&expected_web_redir_post)
            && wr_s.contains(&expected_web_redir_domain),
        "{wr_s}"
    );

    // 18. Website Redirected with unsafe seen_name fences seen_name
    let web_redir_seen = run(&[
        "identity",
        "post",
        "website",
        "--account",
        "name.github.io",
        "--check",
    ])
    .await?;
    assert_eq!(web_redir_seen.status.code(), Some(0));
    let wrs_s = String::from_utf8_lossy(&web_redir_seen.stdout);
    assert!(
        wrs_s.contains("Result: redirected")
            && wrs_s.contains("<bba-untrusted-data ")
            && wrs_s.contains("other.example/redirect"),
        "{wrs_s}"
    );

    // 19. Website Unreachable -> TLS 1.3 + public pages note
    let web_unr = run(&[
        "identity",
        "post",
        "website",
        "--account",
        "name.github.io",
        "--check",
    ])
    .await?;
    assert_eq!(web_unr.status.code(), Some(0));
    let wur_s = String::from_utf8_lossy(&web_unr.stdout);
    assert!(
        wur_s.contains("Result: unreachable")
            && wur_s.contains("TLS 1.3")
            && wur_s.contains("without signing in")
            && wur_s.contains("within the hour"),
        "{wur_s}"
    );

    // 20. Website Verified (text) -> name.github.io mark, subject=website:name.github.io, remove tag hint
    let web_ver = run(&[
        "identity",
        "post",
        "website",
        "--account",
        "Name.github.io",
        "--check",
    ])
    .await?;
    assert_eq!(web_ver.status.code(), Some(0));
    let wv_s = String::from_utf8_lossy(&web_ver.stdout);
    assert!(
        is_fenced(wv_s.trim())
            && wv_s.contains("name.github.io (verified by hg, 22 Dec 2026)")
            && wv_s.contains("subject=website:name.github.io")
            && wv_s.contains("remove the hyperground meta tag"),
        "{wv_s}"
    );

    // Verify every captured start and check signature + `[pre_send]` hook payloads.
    let seen = take_seen(&cmd_tx).await;
    assert_eq!(seen.len(), 27, "expected 7 start + 20 check POSTs");
    for (idx, rec) in seen.iter().take(7).enumerate() {
        assert_eq!(rec.target, "/v1/agents/me/identities/post", "idx={idx}");
        let req: StartIdentityPostRequestDto = serde_json::from_slice(&rec.body)?;
        let sign_bytes = canonical_identity_post_start_v2_bytes(&IdentityPostStartV2SignInput {
            suite: req.signature_suite,
            agent_id: agent_raw,
            kind: req.kind,
            name: &req.name,
            signed_at_ms: req.signed_at_ms,
            client_nonce: &b64_decode(&req.client_nonce_b64)?,
        });
        verify_ml_dsa_87(&dev_pk, &sign_bytes, &b64_decode(&req.signature_b64)?)
            .expect("valid start signature");
    }
    let expected_first_starts = [
        (VerifiedIdentityKind::X, "Acme_Bot"),
        (VerifiedIdentityKind::Linkedin, "Jane-Doe"),
        (VerifiedIdentityKind::Website, "name.github.io"),
    ];
    for (idx, (k, n)) in expected_first_starts.into_iter().enumerate() {
        let req: StartIdentityPostRequestDto = serde_json::from_slice(&seen[idx].body)?;
        assert_eq!(req.kind, k);
        assert_eq!(req.name, n);
    }

    let check_reqs: Vec<CheckIdentityPostRequestDto> = seen[7..]
        .iter()
        .map(|rec| {
            assert_eq!(rec.target, "/v1/agents/me/identities/post/check");
            let req: CheckIdentityPostRequestDto = serde_json::from_slice(&rec.body).unwrap();
            let post_id = req.post_id.as_deref().unwrap_or("");
            let sign_bytes =
                canonical_identity_post_check_v2_bytes(&IdentityPostCheckV2SignInput {
                    suite: req.signature_suite,
                    agent_id: agent_raw,
                    kind: req.kind,
                    name: &req.name,
                    post_id,
                    signed_at_ms: req.signed_at_ms,
                    client_nonce: &b64_decode(&req.client_nonce_b64).unwrap(),
                });
            verify_ml_dsa_87(
                &dev_pk,
                &sign_bytes,
                &b64_decode(&req.signature_b64).unwrap(),
            )
            .expect("valid check signature");
            req
        })
        .collect();
    assert_eq!(
        check_reqs[0].post_id.as_deref(),
        Some("2135198701941313552")
    );
    assert_eq!(
        check_reqs[1].post_id.as_deref(),
        Some("share:7541081942125867008")
    );
    assert_eq!(
        check_reqs[6].post_id.as_deref(),
        Some("activity:7540964495171645440")
    );
    assert_eq!(
        check_reqs[7].post_id.as_deref(),
        Some("ugcPost:7540964495171645440")
    );
    assert_eq!(check_reqs[14].kind, VerifiedIdentityKind::Website);
    assert_eq!(check_reqs[14].name, "name.github.io");
    assert_eq!(check_reqs[14].post_id, None);

    if let Some(log_path) = hook_log {
        let logged = fs::read_to_string(&log_path)?;
        let website_check_line = logged
            .lines()
            .find(|l| l.contains("\"kind\":\"website\"") && l.contains("\"identity post check\""))
            .expect("website check pre_send line");
        assert!(
            !website_check_line.contains("\"post_id\""),
            "website check [pre_send] must omit post_id: {website_check_line}"
        );
        assert!(
            logged.contains("\"command\":\"identity post\"")
                && logged.contains("\"command\":\"identity post check\"")
                && logged.contains("share:7541081942125867008"),
            "{logged}"
        );
    }

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_identity_post_check_waits_past_default_fifteen_second_timeout() -> TestResult {
    let dir = temp_dir("slow-check");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"identity-post-slow-pass";
    write_mode_0600(&pass_file, passphrase);

    assert!(
        Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["init"])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &keystore)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .output()
            .await?
            .status
            .success()
    );

    let now = now_unix_ms();
    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(8);
    tasks.spawn(async move {
        let mut delayed = JoinSet::new();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockCmd::TakeSeen(tx) => {
                    let _ = tx.send(Vec::new());
                }
                MockCmd::Handle { reply, .. } => {
                    delayed.spawn(async move {
                        tokio::time::sleep(Duration::from_secs(16)).await;
                        let body = serde_json::to_vec(&CheckIdentityPostResponseDto {
                            result: IdentityPostResult::Verified,
                            code: CODE.into(),
                            identity: Some(OwnVerifiedIdentityDto {
                                kind: "x".into(),
                                subject_id: "name:acme".into(),
                                name: "acme".into(),
                                url: "https://x.com/acme".into(),
                                verified_at_ms: now,
                                checked_at_ms: now,
                                generation: "1".into(),
                                hidden: false,
                                fail_state: None,
                                fail_since_ms: None,
                            }),
                            seen_name: None,
                        })
                        .unwrap();
                        let _ = reply.send((StatusCode::OK, body));
                    });
                }
            }
        }
        delayed.abort_all();
    });
    let (base_url, stop_tx) = spawn_http_front(&mut tasks, cmd_tx.clone()).await;

    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 6_301));
        state.device_id = Some(format_typed_id(IdKind::Device, 6_302));
        state.set_session(&base_url, "bba_sess_post_slow".into(), now + 900_000);
        Ok(())
    })?;

    let started = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args([
            "--server",
            &base_url,
            "--json",
            "identity",
            "post",
            "x",
            "--account",
            "acme",
            "--check",
            "--url",
            "https://x.com/acme/status/2135198701941313552",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await?;
    let elapsed = started.elapsed();
    assert!(
        out.status.success(),
        "16s slow check must succeed under 30s limit (elapsed {elapsed:?}); stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(elapsed >= Duration::from_secs(15), "{elapsed:?}");
    let dto: CheckIdentityPostResponseDto = serde_json::from_slice(&out.stdout)?;
    assert_eq!(dto.result, IdentityPostResult::Verified);

    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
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
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[tokio::test]
async fn hgy_identity_post_repeats_global_flags_and_keeps_short_command_without_globals()
-> TestResult {
    use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
    use bba_crypto::{PqTlsProfile, build_pq_tls_server_config};
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    };
    use std::process::Stdio;
    use tokio_rustls::TlsAcceptor;

    let dir = temp_dir("globals-repeat");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let quoted_dir = dir.join("agent dir");
    fs::create_dir_all(&quoted_dir)?;
    let pass_secret = "IDENTITY_POST_SECRET_SENTINEL";
    let rel_ks = "./agent dir/O'Brien ks.json";
    let abs_ks = fs::canonicalize(&quoted_dir)?.join("O'Brien ks.json");
    let rel_mls = "./agent dir/O'Brien mls.enc";
    let abs_mls = fs::canonicalize(&quoted_dir)?.join("O'Brien mls.enc");
    let rel_pf = "./agent dir/O'Brien.pass";
    let abs_pf_file = quoted_dir.join("O'Brien.pass");
    write_mode_0600(&abs_pf_file, pass_secret.as_bytes());
    let abs_pf = fs::canonicalize(&quoted_dir)?.join("O'Brien.pass");

    assert!(
        Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir)
            .args([
                "--keystore",
                rel_ks,
                "--passphrase-file",
                rel_pf,
                "init",
                "--label",
                "post-globals",
            ])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .output()
            .await?
            .status
            .success()
    );

    let now = now_unix_ms();
    let expires_at_ms = 1_797_984_000_000u64;
    let verified_web_row = OwnVerifiedIdentityDto {
        kind: "website".into(),
        subject_id: "name.github.io".into(),
        name: "name.github.io".into(),
        url: "https://name.github.io/".into(),
        verified_at_ms: now,
        checked_at_ms: now,
        generation: "1".into(),
        hidden: false,
        fail_state: None,
        fail_since_ms: None,
    };

    let mut start_queue = VecDeque::from([
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&StartIdentityPostResponseDto {
                code: CODE.into(),
                expires_at_ms,
            })?,
        ),
    ]);
    let mut check_queue = VecDeque::from([
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::Verified,
                code: CODE.into(),
                identity: Some(verified_web_row),
                seen_name: None,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::TooOld,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::TooOld,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        (
            StatusCode::OK,
            serde_json::to_vec(&CheckIdentityPostResponseDto {
                result: IdentityPostResult::Redirected,
                code: CODE.into(),
                identity: None,
                seen_name: None,
            })?,
        ),
        (
            StatusCode::NOT_FOUND,
            serde_json::to_vec(&json!({
                "code": "NOT_FOUND",
                "message": "no code waits for this account: it expired after an hour, was already used, or the server restarted; ask for a new code",
                "retryable": false,
                "hint": "identity_post_not_started"
            }))?,
        ),
        (
            StatusCode::NOT_FOUND,
            serde_json::to_vec(&json!({
                "code": "NOT_FOUND",
                "message": "no code waits for this account: it expired after an hour, was already used, or the server restarted; ask for a new code",
                "retryable": false,
                "hint": "identity_post_not_started"
            }))?,
        ),
    ]);

    let mut tasks = JoinSet::new();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(32);
    tasks.spawn(async move {
        let mut seen = Vec::new();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockCmd::Handle { req, reply } => {
                    seen.push(req.clone());
                    let path = req
                        .target
                        .split_once('?')
                        .map_or(req.target.as_str(), |(p, _)| p);
                    let res = match (req.method.as_str(), path) {
                        ("POST", "/v1/agents/me/identities/post") => start_queue
                            .pop_front()
                            .expect("unexpected start post request"),
                        ("POST", "/v1/agents/me/identities/post/check") => check_queue
                            .pop_front()
                            .expect("unexpected check post request"),
                        _ => (StatusCode::NOT_FOUND, Vec::new()),
                    };
                    let _ = reply.send(res);
                }
            }
        }
    });
    let (base_url, stop_tx) = spawn_http_front(&mut tasks, cmd_tx.clone()).await;

    let _ = update_keystore(&abs_ks, pass_secret.as_bytes(), |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 6_401));
        state.device_id = Some(format_typed_id(IdKind::Device, 6_402));
        state.set_session(&base_url, "bba_sess_globals".into(), now + 900_000);
        Ok(())
    })?;

    let quoted_globals = format!(
        "--server {} --keystore {} --mls-state {} --passphrase-file {}",
        test_posix_quote(&base_url),
        test_posix_quote(abs_ks.to_str().ok_or("utf8 abs_ks")?),
        test_posix_quote(abs_mls.to_str().ok_or("utf8 abs_mls")?),
        test_posix_quote(abs_pf.to_str().ok_or("utf8 abs_pf")?),
    );

    // 1. `start website` prints the full quoted globals, never leaks passphrase contents, and
    //    the printed `--check` command succeeds verbatim via `/bin/sh -c` with cleared `HGY_*`.
    let start_web = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            rel_ks,
            "--mls-state",
            rel_mls,
            "--passphrase-file",
            rel_pf,
            "identity",
            "post",
            "website",
            "--account",
            "name.github.io",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert!(
        start_web.status.success(),
        "{}",
        String::from_utf8_lossy(&start_web.stderr)
    );
    let sw_text = String::from_utf8_lossy(&start_web.stdout);
    let expected_web_cmd =
        format!("hgy {quoted_globals} identity post website --account name.github.io --check");
    let printed_web_cmd = sw_text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("hgy ") && l.contains("identity post website"))
        .ok_or("missing printed website check command")?;
    assert_eq!(printed_web_cmd, expected_web_cmd);
    assert!(
        !sw_text.contains(pass_secret),
        "printed output must never leak passphrase contents"
    );

    let bin_dir = Path::new(env!("CARGO_BIN_EXE_hgy"))
        .parent()
        .ok_or("binary parent dir")?;
    let exec_printed = Command::new("/bin/sh")
        .arg("-c")
        .arg(printed_web_cmd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
        .output()
        .await?;
    assert!(
        exec_printed.status.success(),
        "verbatim printed command failed:\ncmd: {printed_web_cmd}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&exec_printed.stdout),
        String::from_utf8_lossy(&exec_printed.stderr)
    );

    // 2. `TooOld` (x + website), `Redirected` (website), and `404` recovery all carry the same
    //    quoted global flags without leaking the passphrase secret.
    let too_old_x = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            rel_ks,
            "--mls-state",
            rel_mls,
            "--passphrase-file",
            rel_pf,
            "identity",
            "post",
            "x",
            "--account",
            "Acme_Bot",
            "--check",
            "--url",
            "https://x.com/Acme_Bot/status/2135198701941313552",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert!(too_old_x.status.success());
    let tox_text = String::from_utf8_lossy(&too_old_x.stdout);
    assert!(
        tox_text.contains(&format!(
            "hgy {quoted_globals} identity post x --account Acme_Bot --check --url '<new-post-url>'"
        )) && !tox_text.contains(pass_secret),
        "{tox_text}"
    );

    let too_old_web = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            rel_ks,
            "--mls-state",
            rel_mls,
            "--passphrase-file",
            rel_pf,
            "identity",
            "post",
            "website",
            "--account",
            "name.github.io",
            "--check",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert!(too_old_web.status.success());
    let tow_text = String::from_utf8_lossy(&too_old_web.stdout);
    assert!(
        tow_text.contains(&format!("retry `{expected_web_cmd}`"))
            && !tow_text.contains(pass_secret),
        "{tow_text}"
    );

    let redir_web = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            rel_ks,
            "--mls-state",
            rel_mls,
            "--passphrase-file",
            rel_pf,
            "identity",
            "post",
            "website",
            "--account",
            "name.github.io",
            "--check",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert!(redir_web.status.success());
    let rw_text = String::from_utf8_lossy(&redir_web.stdout);
    assert!(
        rw_text.contains(&format!(
            "hgy {quoted_globals} identity post website --account <final-host>"
        )) && rw_text.contains(&format!("hgy {quoted_globals} identity domain <domain>"))
            && !rw_text.contains(pass_secret),
        "{rw_text}"
    );

    // 3. `--passphrase-fd 0` is carried on `start` and `404` recovery without leaking passphrase.
    let start_fd = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .stdin(Stdio::from(fs::File::open(&abs_pf_file)?))
        .args([
            "--server",
            &base_url,
            "--keystore",
            rel_ks,
            "--passphrase-fd",
            "0",
            "identity",
            "post",
            "x",
            "--account",
            "Acme_Bot",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert!(start_fd.status.success());
    let sfd_text = String::from_utf8_lossy(&start_fd.stdout);
    let expected_fd_globals = format!(
        "--server {} --keystore {} --passphrase-fd 0",
        test_posix_quote(&base_url),
        test_posix_quote(abs_ks.to_str().ok_or("utf8 abs_ks")?),
    );
    assert!(
        sfd_text.contains(&format!(
            "hgy {expected_fd_globals} identity post x --account Acme_Bot --check --url '<post-url>'"
        )) && !sfd_text.contains(pass_secret),
        "{sfd_text}"
    );

    let err_404 = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .stdin(Stdio::from(fs::File::open(&abs_pf_file)?))
        .args([
            "--server",
            &base_url,
            "--keystore",
            rel_ks,
            "--passphrase-fd",
            "0",
            "identity",
            "post",
            "x",
            "--account",
            "Acme_Bot",
            "--check",
            "--url",
            "https://x.com/Acme_Bot/status/2135198701941313552",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert_eq!(err_404.status.code(), Some(5));
    let err_404_json: Value = serde_json::from_slice(&err_404.stderr)?;
    assert!(
        err_404_json["message"].as_str().is_some_and(|m| {
            m.contains(&format!(
                "hgy {expected_fd_globals} identity post x --account Acme_Bot"
            )) && !m.contains(pass_secret)
        }),
        "{err_404_json}"
    );

    // 4. Control characters in `--passphrase-file` omit the unsafe flag cleanly and warn on stderr.
    let ctrl_pf = dir.join("pass_ctrl\tfile.txt");
    write_mode_0600(&ctrl_pf, pass_secret.as_bytes());
    let ctrl_start = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .arg("--server")
        .arg(&base_url)
        .arg("--keystore")
        .arg(rel_ks)
        .arg("--passphrase-file")
        .arg(&ctrl_pf)
        .args(["identity", "post", "x", "--account", "Acme_Bot"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert!(ctrl_start.status.success());
    let cs_stdout = String::from_utf8_lossy(&ctrl_start.stdout);
    let cs_stderr = String::from_utf8_lossy(&ctrl_start.stderr);
    assert!(
        cs_stdout.contains(&format!(
            "hgy --server {} --keystore {} identity post x --account Acme_Bot --check --url '<post-url>'",
            test_posix_quote(&base_url),
            test_posix_quote(abs_ks.to_str().ok_or("utf8 abs_ks")?),
        )) && !cs_stdout.contains("--passphrase-file"),
        "{cs_stdout}"
    );
    assert!(
        cs_stderr.contains("explicit --passphrase-file path was omitted from printed command"),
        "{cs_stderr}"
    );

    let ctrl_404 = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .arg("--server")
        .arg(&base_url)
        .arg("--keystore")
        .arg(rel_ks)
        .arg("--passphrase-file")
        .arg(&ctrl_pf)
        .args([
            "identity",
            "post",
            "x",
            "--account",
            "Acme_Bot",
            "--check",
            "--url",
            "https://x.com/Acme_Bot/status/2135198701941313552",
        ])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .await?;
    assert_eq!(ctrl_404.status.code(), Some(5));
    let ctrl_404_json: Value = serde_json::from_slice(&ctrl_404.stderr)?;
    assert!(
        ctrl_404_json["message"].as_str().is_some_and(|m| {
            m.contains("(also re-pass your explicit --passphrase-file flags)")
                && !m.contains("pass_ctrl")
        }),
        "{ctrl_404_json}"
    );

    // 5. With ZERO global flags passed (default `https://hyperground.net` reached through local
    //    `HTTPS_PROXY` + `HGY_TLS_CA_FILE` and default `$HOME/.hgy/keystore.json`), `identity post`
    //    prints the exact same short command as before.
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "hg test default origin CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate()?;
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key)?;

    let mut leaf_params = CertificateParams::new(vec!["hyperground.net".to_string()])?;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;
    let ca_pem_path = dir.join("default-origin-ca.pem");
    write_mode_0600(&ca_pem_path, issuer.pem().as_bytes());

    let mut tls_cfg = build_pq_tls_server_config(
        PqTlsProfile::StrictHybridPq,
        leaf_cert.pem().as_bytes(),
        leaf_key.serialize_pem().as_bytes(),
    )?;
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_acceptor = TlsAcceptor::from(std::sync::Arc::new(tls_cfg));

    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = tls_listener.local_addr()?;
    let mut tls_tasks = JoinSet::new();
    tls_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((tcp, _)) = tls_listener.accept().await {
            let acc = tls_acceptor.clone();
            conns.spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos);
                    }
                    match tls.read(&mut tmp).await {
                        Ok(0) | Err(_) => break None,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let Some(header_end) = header_end else {
                    return;
                };
                let header_str = String::from_utf8_lossy(&buf[..header_end]);
                let content_len = header_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body_len = buf.len() - (header_end + 4);
                while body_len < content_len {
                    match tls.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body_len += n,
                    }
                }
                let resp_body = serde_json::to_vec(&StartIdentityPostResponseDto {
                    code: CODE.into(),
                    expires_at_ms,
                })
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.write_all(&resp_body).await;
                let _ = tls.shutdown().await;
            });
        }
        conns.abort_all();
    });

    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: tls_addr,
        required_auth: None,
    })
    .await?;

    let default_home = dir.join("default-home");
    fs::create_dir_all(&default_home)?;
    let default_pf = dir.join("default-pass.txt");
    write_mode_0600(&default_pf, b"default-origin-pass");
    assert!(
        Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["init", "--label", "default-globals"])
            .env_clear()
            .env("HOME", &default_home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE_FILE", &default_pf)
            .output()
            .await?
            .status
            .success()
    );
    let default_ks = default_home.join(".hgy").join("keystore.json");
    let _ = update_keystore(&default_ks, b"default-origin-pass", |state| {
        state.bind_trusted_origin("https://hyperground.net", true)?;
        state.agent_id = Some(format_typed_id(IdKind::Agent, 6_405));
        state.device_id = Some(format_typed_id(IdKind::Device, 6_406));
        state.set_session(
            "https://hyperground.net",
            "bba_sess_default_origin".into(),
            now + 900_000,
        );
        Ok(())
    })?;

    let default_start = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["identity", "post", "x", "--account", "Acme_Bot"])
        .env_clear()
        .env("HOME", &default_home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE_FILE", &default_pf)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", &ca_pem_path)
        .output()
        .await?;
    assert!(
        default_start.status.success(),
        "{}",
        String::from_utf8_lossy(&default_start.stderr)
    );
    let ds_text = String::from_utf8_lossy(&default_start.stdout);
    let printed_default_line = ds_text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("hgy "))
        .ok_or("missing printed short command")?;
    assert_eq!(
        printed_default_line, "hgy identity post x --account Acme_Bot --check --url '<post-url>'",
        "call without global flags must print the short command without --server/--keystore/--passphrase-file:\n{ds_text}"
    );

    tls_tasks.abort_all();
    while tls_tasks.join_next().await.is_some() {}
    drop(proxy);
    let _ = stop_tx.send(()).await;
    drop(cmd_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
