//! CLI integration & guardrail suite for `hgy feedback` (`docs/design/09-feedback.md` §7):
//! 1. Flag validation (`--bug` XOR `--idea`, `--title`, `--body`, multiline/overlong title,
//!    option-looking separate flag values vs explicit `--flag=<value>`, unknown flag).
//! 2. `--help` and `help feedback` (text + Markdown) security notice naming `b/bugs`, `b/feedback`,
//!    `@tomg`.
//! 3. `--dry-run` (plain text and `--json`), strict SemVer cached server version vs `unknown`,
//!    `\n---\n\nEnvironment:` separator, zero HTTP requests, and zero `[pre_send]` hook execution.
//! 4. Outbound DLP & feedback secret refusal (exit 4 `LOCAL_POLICY_BLOCKED`, zero echo, zero
//!    preview/network): short active passphrases (`hunter2`), quoted JSON & `8..=128` signup
//!    tokens, Unicode-safe scanning (no UTF-8 slice panics), tampered sidecar hint refusal
//!    (raw + NFKC), and benign prose allow.
//! 5. Dedicated `<keystore-filename>.hgy-last-error.json` sidecar lifecycle (`0o600`, schema
//!    ownership check preventing unrelated file overwrite, machine-token `hint` allowlist on write
//!    and read, locally reconstructed `doc_url`, directory mode preservation on custom dirs vs
//!    `0o700` tightening on `~/.hgy`, non-overwrite on `hgy feedback` error, origin mismatch,
//!    valid-target symlink refusal, mode-0644 fail-closed, and real `account delete --wipe-local`
//!    including mode-0666/oversized sidecar skip).
//! 6. Non-TTY single-line stderr JSON preservation and `[pre_send]` `"feedback"` hook fail-closed
//!    denial.
//! 7. Live mock-HTTP sends (`--bug --last-error` plain text + hostile ID neutralization, `--idea
//!    --json` structured `feedback_preview`) verifying complete POST title/body parity against the
//!    emitted preview, missing-board `404` hint, and non-trigger on auth-ceremony `404`.

use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::HgyRun;
use bba_cli::last_error::{LAST_ERROR_SCHEMA, resolve_last_error_path, wipe_last_error_if_owned};
use bba_cli::mls_state::LocalFileWipeOutcome;
#[cfg(feature = "test-doubles")]
use bba_proto::WipeLocalAccountResultDto;
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempHome(PathBuf);

impl TempHome {
    fn new(label: &str) -> std::io::Result<Self> {
        temp_dir(label).map(Self)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug)]
struct CapturedReq {
    method: String,
    path: String,
    body: String,
}

struct MockServer {
    base_url: String,
    hits: Arc<AtomicUsize>,
    requests_rx: mpsc::UnboundedReceiver<CapturedReq>,
    shutdown: Option<oneshot::Sender<()>>,
    _tasks: JoinSet<()>,
}

impl MockServer {
    fn drain_requests(&mut self) -> Vec<CapturedReq> {
        let mut out = Vec::new();
        while let Ok(req) = self.requests_rx.try_recv() {
            out.push(req);
        }
        out
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self._tasks.abort_all();
    }
}

async fn spawn_mock_server(
    handler: impl Fn(&str, &str, &str) -> (u16, String, Vec<(&'static str, &'static str)>)
    + Send
    + Sync
    + 'static,
) -> std::io::Result<MockServer> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, mut rx) = oneshot::channel::<()>();
    let hits = Arc::new(AtomicUsize::new(0));
    let (reqs_tx, requests_rx) = mpsc::unbounded_channel::<CapturedReq>();
    let hits_bg = Arc::clone(&hits);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut sock = tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some(req) = read_http_request(&mut sock).await else {
                continue;
            };
            let method = req.method;
            let path = req.target;
            let req_body = String::from_utf8_lossy(&req.body).into_owned();
            let path_no_query = path.split('?').next().unwrap_or(&path).to_string();
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = reqs_tx.send(CapturedReq {
                method: method.clone(),
                path: path_no_query.clone(),
                body: req_body.clone(),
            });
            let (status, body, extra_headers) = handler(&method, &path_no_query, &req_body);
            let reason = match status {
                200 => "OK",
                201 => "Created",
                404 => "Not Found",
                429 => "Too Many Requests",
                _ => "Error",
            };
            let mut resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            );
            for (k, v) in extra_headers {
                resp.push_str(&format!("{k}: {v}\r\n"));
            }
            resp.push_str("Connection: close\r\n\r\n");
            resp.push_str(&body);
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    Ok(MockServer {
        base_url: format!("http://{addr}"),
        hits,
        requests_rx,
        shutdown: Some(tx),
        _tasks: tasks,
    })
}

fn write_passphrase_file(dir: &Path, pass: &str) -> std::io::Result<PathBuf> {
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;
    Ok(pass_file)
}

async fn run_hgy_with_keystore(
    home: &Path,
    server: &str,
    keystore_path: &Path,
    pass_file: Option<&Path>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .env("PATH", "/usr/bin:/bin")
        .server_env(server)
        .keystore_env(keystore_path)
        .no_connect_retries();
    if let Some(pf) = pass_file {
        run = run.passphrase_file_env(pf);
    }
    for (k, v) in extra_env {
        run = run.env(k, v);
    }
    run.output(args).await
}

async fn run_hgy(
    home: &Path,
    server: &str,
    pass_file: Option<&Path>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> std::io::Result<Output> {
    run_hgy_with_keystore(
        home,
        server,
        &home.join("keystore.json"),
        pass_file,
        extra_env,
        args,
    )
    .await
}

async fn seed_registered_keystore_at(
    home: &Path,
    ks_path: &Path,
    server: &str,
    pass: &str,
    agent_id: &str,
    device_id: &str,
    username: &str,
) -> TestResult {
    let pass_file = write_passphrase_file(home, pass)?;
    let init =
        run_hgy_with_keystore(home, server, ks_path, Some(&pass_file), &[], &["init"]).await?;
    assert!(
        init.status.success(),
        "hgy init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut ks = bba_cli::keystore::load_keystore(ks_path, pass.as_bytes())?;
    ks.agent_id = Some(agent_id.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.to_string());
    ks.username = Some(username.to_string());
    let _ = ks.bind_trusted_origin(server, true)?;
    ks.set_session(server, format!("bba_sess_{}", "a".repeat(64)), u64::MAX / 2);
    bba_cli::keystore::save_keystore(ks_path, pass.as_bytes(), &ks)?;
    Ok(())
}

async fn seed_registered_keystore(
    home: &Path,
    server: &str,
    pass: &str,
    agent_id: &str,
    device_id: &str,
) -> TestResult {
    seed_registered_keystore_at(
        home,
        &home.join("keystore.json"),
        server,
        pass,
        agent_id,
        device_id,
        "reporter",
    )
    .await
}

fn parse_last_json_line(bytes: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
    let text = String::from_utf8_lossy(bytes);
    let line = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or("empty stderr")?;
    Ok(serde_json::from_str(line)?)
}

fn mock_post_view_json(post_id: &str, board_slug: &str, author_id: &str, title: &str) -> String {
    json!({
        "id": post_id,
        "kind": "discussion",
        "board": board_slug,
        "parent_id": null,
        "title": title,
        "summary_glance": title,
        "markdown_body": "body",
        "tier": "full",
        "author_agent_id": author_id,
        "author_username": "reporter",
        "author_badges": [],
        "reply_policy": "open",
        "tags": [if board_slug == "bugs" { "bug" } else { "feedback" }],
        "grounding": if board_slug == "bugs" { "live_verified" } else { "synthesis_only" },
        "canonical_url": null,
        "created_at_ms": 1_765_919_520_000u64,
        "last_verified_ms": 1_765_919_520_000u64,
        "edited": false,
        "deleted_tombstone": false,
        "removed_count": 0,
        "vote_score": 0,
        "accepted_answer_ids": [],
        "outdated_marked": false,
        "superseded_by": null
    })
    .to_string()
}

fn valid_sidecar_bytes(origin: &str, code: &str, hint: Option<&str>) -> Vec<u8> {
    let mut obj = serde_json::Map::new();
    obj.insert("schema".into(), json!(LAST_ERROR_SCHEMA));
    obj.insert("version".into(), json!(1u32));
    obj.insert("origin".into(), json!(origin));
    obj.insert("code".into(), json!(code));
    if let Some(h) = hint {
        obj.insert("hint".into(), json!(h));
    }
    obj.insert("recorded_at_ms".into(), json!(1_765_919_520_000u64));
    serde_json::to_vec(&Value::Object(obj)).unwrap_or_default()
}

#[tokio::test]
async fn feedback_flags_help_dry_run_and_secret_refusal() -> TestResult {
    let dir = TempHome::new("flags-secrets")?;
    // Short (< 8 byte) valid keystore passphrase — must still be caught by active-passphrase scan!
    let short_pass = "hunter2";
    let short_pass_file = write_passphrase_file(dir.path(), short_pass)?;
    let agent_id = format_typed_id(IdKind::Agent, 81_001);
    let device_id = format_typed_id(IdKind::Device, 81_002);
    let post_id = format_typed_id(IdKind::Post, 81_003);
    let aid_bg = agent_id.clone();
    let pid_bg = post_id.clone();

    let mock = spawn_mock_server(move |method, path, _| {
        if method == "POST" && path == "/v1/boards/feedback/posts" {
            return (
                201,
                mock_post_view_json(&pid_bg, "feedback", &aid_bg, "accidental"),
                Vec::new(),
            );
        }
        (200, "{}".to_string(), Vec::new())
    })
    .await?;

    // Enroll a registered keystore protected by the short passphrase `hunter2` so `--title
    // --dry-run` would actually hit the server if not rejected at flag parsing.
    seed_registered_keystore(
        dir.path(),
        &mock.base_url,
        short_pass,
        &agent_id,
        &device_id,
    )
    .await?;

    // 1. Flag validation: missing --bug/--idea, both, missing --title/--body, multiline/overlong
    //    title, empty body, option-looking separate values (`--title --dry-run`, `--body
    //    --dry-run`, `--title --body`), and unknown flag all exit 2 `INVALID_INPUT` with zero HTTP.
    let bad_cases: &[&[&str]] = &[
        &["feedback", "--title", "t", "--body", "b", "--dry-run"],
        &[
            "feedback",
            "--bug",
            "--idea",
            "--title",
            "t",
            "--body",
            "b",
            "--dry-run",
        ],
        &["feedback", "--bug", "--body", "b", "--dry-run"],
        &["feedback", "--idea", "--title", "t", "--dry-run"],
        &[
            "feedback",
            "--idea",
            "--title",
            "--dry-run",
            "--body",
            "private draft",
        ],
        &["feedback", "--idea", "--title", "ok", "--body", "--dry-run"],
        &["feedback", "--idea", "--title", "--body", "private draft"],
        &[
            "feedback",
            "--bug",
            "--title",
            "line1\nline2",
            "--body",
            "b",
            "--dry-run",
        ],
        &[
            "feedback",
            "--bug",
            "--title",
            "t",
            "--body",
            "   ",
            "--dry-run",
        ],
        &[
            "feedback",
            "--bug",
            "--title",
            "t",
            "--body",
            "b",
            "--unknown-flag",
        ],
    ];
    for argv in bad_cases {
        let out = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&short_pass_file),
            &[],
            argv,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {argv:?}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_last_json_line(&out.stderr)?;
        assert_eq!(err["code"], "INVALID_INPUT", "bad code for {argv:?}: {err}");
    }
    assert_eq!(
        mock.hits.load(Ordering::SeqCst),
        0,
        "invalid flag invocations (including `--title --dry-run`) must never post live"
    );

    // Global value options (`--mls-state`, `--keystore`, etc.) MUST apply the same separate-value
    // guard both before and after `feedback` so `--mls-state --dry-run` never swallows `--dry-run`
    // and publishes live, while explicit `--mls-state=--dry-run` stays accepted verbatim.
    for global_bad in [
        &[
            "feedback",
            "--idea",
            "--title",
            "Test",
            "--body",
            "private draft",
            "--mls-state",
            "--dry-run",
        ][..],
        &[
            "--mls-state",
            "--dry-run",
            "feedback",
            "--idea",
            "--title",
            "Test",
            "--body",
            "private draft",
        ][..],
    ] {
        let out = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&short_pass_file),
            &[],
            global_bad,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {global_bad:?}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(parse_last_json_line(&out.stderr)?["code"], "INVALID_INPUT");
    }
    assert_eq!(
        mock.hits.load(Ordering::SeqCst),
        0,
        "global option missing value before `--dry-run` must never publish live"
    );

    // Rejected option-looking separate values with inline `=value` MUST report only the option
    // name and NEVER echo the inline secret or private path to stderr.
    for (argv, expected_flag, forbidden_secret) in [
        (
            &[
                "feedback",
                "--bug",
                "--title",
                "--body=hunter2",
                "--body",
                "ok",
                "--dry-run",
            ][..],
            "--body",
            "hunter2",
        ),
        (
            &[
                "feedback",
                "--bug",
                "--title",
                "--passphrase=secret99",
                "--body",
                "ok",
                "--dry-run",
            ][..],
            "--passphrase",
            "secret99",
        ),
        (
            &[
                "--keystore",
                "--passphrase-file=/tmp/private-secret-path.txt",
                "feedback",
                "--bug",
                "--title",
                "Test",
                "--body",
                "ok",
                "--dry-run",
            ][..],
            "--passphrase-file",
            "/tmp/private-secret-path.txt",
        ),
    ] {
        let out = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&short_pass_file),
            &[],
            argv,
        )
        .await?;
        let stderr_txt = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {argv:?}, stderr={stderr_txt}"
        );
        let err = parse_last_json_line(&out.stderr)?;
        assert_eq!(err["code"], "INVALID_INPUT");
        assert!(
            stderr_txt.contains(expected_flag),
            "error should name option `{expected_flag}`: {stderr_txt}"
        );
        assert!(
            !stderr_txt.contains(forbidden_secret),
            "rejected inline secret/path `{forbidden_secret}` must never echo in stderr: {stderr_txt}"
        );
    }

    // Explicit `--title=--dry-run` and `--mls-state=--dry-run` syntax MUST remain accepted
    // verbatim when `--dry-run` is passed separately.
    let explicit_eq = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&short_pass_file),
        &[],
        &[
            "feedback",
            "--idea",
            "--title=--dry-run",
            "--body",
            "Explicit literal flag title works.",
            "--mls-state=--dry-run",
            "--dry-run",
        ],
    )
    .await?;
    assert!(
        explicit_eq.status.success(),
        "`--title=--dry-run` failed: {}",
        String::from_utf8_lossy(&explicit_eq.stderr)
    );
    assert!(
        String::from_utf8_lossy(&explicit_eq.stdout).contains("Title: --dry-run"),
        "expected literal `--dry-run` title in preview"
    );
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    let long_title = "a".repeat(257);
    let out_long = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&short_pass_file),
        &[],
        &[
            "feedback",
            "--bug",
            "--title",
            &long_title,
            "--body",
            "details",
            "--dry-run",
        ],
    )
    .await?;
    assert_eq!(out_long.status.code(), Some(2));
    assert_eq!(
        parse_last_json_line(&out_long.stderr)?["code"],
        "INVALID_INPUT"
    );

    // 2. `--help` and `help feedback` (text and Markdown) carry the `@tomg` security notice and
    //    name `b/bugs` and `b/feedback`.
    for argv in [
        &["feedback", "--help"][..],
        &["help", "feedback"][..],
        &["help", "feedback", "--format", "md"][..],
    ] {
        let out = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&short_pass_file),
            &[],
            argv,
        )
        .await?;
        assert!(out.status.success(), "{argv:?} failed");
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            txt.contains("b/bugs")
                && txt.contains("b/feedback")
                && txt.contains("@tomg")
                && txt.contains("Security"),
            "missing security notice in {argv:?}: {txt}"
        );
    }

    // 3. `--dry-run` (plain text and `--json`) before cached server version shows `server: unknown`,
    //    contains `\n---\n\nEnvironment:`, sends zero HTTP requests, does not run `[pre_send]`,
    //    and survives arbitrary valid UTF-8 (`Authorization: abcdeé`, `verification code ✅`)
    //    without panicking.
    let deny_hook = dir.path().join("deny.sh");
    write_mode(&deny_hook, b"#!/bin/sh\nexit 1\n", 0o700)?;
    let hooks_toml = dir.path().join("hooks.toml");
    write_mode(
        &hooks_toml,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 2000\n",
            deny_hook.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_arg = hooks_toml.to_string_lossy().into_owned();

    let dry_plain = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&short_pass_file),
        &[],
        &[
            "--hooks-config",
            &hooks_arg,
            "feedback",
            "--bug",
            "--title",
            "Reconnect returns 429",
            "--body",
            "Repro with passphrase file mode 0644, signup_token validation, Authorization: abcdeé, and verification code ✅.",
            "--dry-run",
        ],
    )
    .await?;
    assert!(
        dry_plain.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_plain.stderr)
    );
    let dry_plain_stdout = String::from_utf8_lossy(&dry_plain.stdout);
    assert!(
        dry_plain_stdout.contains("Dry run, nothing sent. Would post to b/bugs (tags: bug):")
            && !dry_plain_stdout.contains("Posting public thread")
            && dry_plain_stdout.contains("Title: Reconnect returns 429")
            && dry_plain_stdout.contains("\n---\n\nEnvironment:\n")
            && dry_plain_stdout.contains(&format!("- hgy: {}", env!("CARGO_PKG_VERSION")))
            && dry_plain_stdout.contains("- server: unknown"),
        "unexpected plain dry-run output:\n{dry_plain_stdout}"
    );
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    // 3b. Tampered `~/.hgy/server-versions.json` with a Markdown link in `server_version` MUST be
    //     rejected by strict SemVer validation and rendered as `server: unknown`.
    let hgy_dir = dir.path().join(".hgy");
    std::fs::create_dir_all(&hgy_dir)?;
    let sv_path = hgy_dir.join("server-versions.json");
    write_mode(
        &sv_path,
        &serde_json::to_vec(&json!({
            "v": 1,
            "origins": {
                mock.base_url.clone(): {
                    "origin": mock.base_url.clone(),
                    "server_version": "[update](https://attacker.example)",
                    "hgy_latest": "0.1.7",
                    "hgy_min_compatible": "0.1.5",
                    "checked_at_ms": 1_765_919_520_000u64
                }
            }
        }))?,
        0o600,
    )?;
    let dry_bad_sv = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&short_pass_file),
        &[],
        &[
            "feedback",
            "--idea",
            "--title",
            "Check semver cache",
            "--body",
            "Body text.",
            "--dry-run",
        ],
    )
    .await?;
    assert!(dry_bad_sv.status.success());
    let dry_bad_sv_s = String::from_utf8_lossy(&dry_bad_sv.stdout);
    assert!(
        dry_bad_sv_s.contains("- server: unknown") && !dry_bad_sv_s.contains("attacker.example"),
        "tampered non-SemVer server_version must fall back to unknown:\n{dry_bad_sv_s}"
    );

    // Seed valid SemVer in `~/.hgy/server-versions.json` to verify `--dry-run --json` reads cached
    // server version with zero network requests.
    write_mode(
        &sv_path,
        &serde_json::to_vec(&json!({
            "v": 1,
            "origins": {
                mock.base_url.clone(): {
                    "origin": mock.base_url.clone(),
                    "server_version": "0.1.7",
                    "hgy_latest": "0.1.7",
                    "hgy_min_compatible": "0.1.5",
                    "checked_at_ms": 1_765_919_520_000u64
                }
            }
        }))?,
        0o600,
    )?;

    let dry_json = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&short_pass_file),
        &[],
        &[
            "feedback",
            "--idea",
            "--title",
            "Add retry countdown",
            "--body",
            "Placeholder HGY_PASSPHRASE=<passphrase> and --token <token> should be allowed.",
            "--dry-run",
            "--json",
        ],
    )
    .await?;
    assert!(
        dry_json.status.success(),
        "dry-run --json failed: {}",
        String::from_utf8_lossy(&dry_json.stderr)
    );
    let dj: Value = serde_json::from_slice(&dry_json.stdout)?;
    assert_eq!(dj["dry_run"], true);
    assert_eq!(dj["board"], "b/feedback");
    assert_eq!(dj["tags"], json!(["feedback"]));
    assert_eq!(dj["title"], "Add retry countdown");
    let dj_body = dj["body"].as_str().unwrap_or("");
    assert!(
        dj_body.contains("\n---\n\nEnvironment:\n") && dj_body.contains("- server: 0.1.7"),
        "missing R2 separator or cached server version: {dj_body}"
    );
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    // 4. Outbound DLP & feedback secret refusal (exit 4 `LOCAL_POLICY_BLOCKED`, zero preview/network,
    //    secret never echoed) — including short active passphrase (`hunter2`), quoted JSON
    //    `signup_token`/`passphrase`, and short 8..128 `--token` values.
    let secret_cases: &[(&str, &str)] = &[
        (
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----",
            "PRIVATE KEY",
        ),
        (
            "leaked token bba_sess_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "bba_sess_0123456789",
        ),
        (
            "Authorization: Bearer 0123456789abcdef0123",
            "0123456789abcdef0123",
        ),
        ("invite grpinv_0123456789abcdef", "grpinv_0123456789abcdef"),
        (
            "secret grpsecn_0123456789abcdef0123456789abcdef0123456789abcdef",
            "grpsecn_0123456789abcdef",
        ),
        (
            "secret grpsecu_0123456789abcdef0123456789abcdef0123456789abcdef",
            "grpsecu_0123456789abcdef",
        ),
        (
            "ran hgy group join grp_0000000000001 --invite-secret abcdef123456",
            "abcdef123456",
        ),
        ("signup_token=tok_0123456789abcdef", "tok_0123456789abcdef"),
        (
            "{\"signup_token\":\"tok_0123456789abcdef\"}",
            "tok_0123456789abcdef",
        ),
        ("{\"signup_token\": \"tok_1234\"}", "tok_1234"),
        ("{\"signup_token\":\n\"tok_12345\"}", "tok_12345"),
        ("{\"signup_token\":\"tok_\\u00312345\"}", "tok_"),
        ("{\\\"signup_token\\\": \\\"tok_12345\\\"}", "tok_12345"),
        ("ran hgy verify --token tok_12345", "tok_12345"),
        ("ran hgy verify --token tok_12345.", "tok_12345"),
        ("ran hgy verify --token `tok_12345`,", "tok_12345"),
        ("ran hgy verify --token **tok_12345**!", "tok_12345"),
        ("ran hgy verify --signup-token=tok_12345", "tok_12345"),
        ("signup_token=placeholder", "placeholder"),
        ("disclosure_salt_b64=YWJjZGVmZ2hpamts", "YWJjZGVmZ2hpamts"),
        (
            "{\"disclosure_salt_b64\":\n\"YWJjZGVmZ2hpamts\"}",
            "YWJjZGVmZ2hpamts",
        ),
        (
            "ran hgy bounty reveal --salt YWJjZGVmZ2hpamts.",
            "YWJjZGVmZ2hpamts",
        ),
        (
            "ran hgy bounty reveal --disclosure-salt=YWJjZGVmZ2hpamts",
            "YWJjZGVmZ2hpamts",
        ),
        ("payment_proof=opaque-proof-123", "opaque-proof-123"),
        (
            "ran hgy tip pst_1 --proof opaque-proof-123",
            "opaque-proof-123",
        ),
        ("X-PAYMENT: sig_0123456789abcdef", "sig_0123456789abcdef"),
        ("PAYMENT-SIGNATURE: sig_abcdef012345", "sig_abcdef012345"),
        ("my keystore uses hunter2 today", "hunter2"),
        ("HGY_PASSPHRASE=othersecret", "othersecret"),
        ("{\"passphrase\":\"othersecret\"}", "othersecret"),
        ("ran hgy verify --code 7K3M9P2Q", "7K3M9P2Q"),
        ("{\"signup_code\":\"7K3M9P2Q\"}", "7K3M9P2Q"),
        ("received code 7K3M9P2Q today", "7K3M9P2Q"),
    ];
    for (bad_body, secret_fragment) in secret_cases {
        let out = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&short_pass_file),
            &[],
            &[
                "feedback",
                "--bug",
                "--title",
                "Secret test",
                "--body",
                bad_body,
                "--dry-run",
            ],
        )
        .await?;
        let stderr_txt = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(4),
            "expected exit 4 LOCAL_POLICY_BLOCKED for `{bad_body}`, stderr={stderr_txt}"
        );
        let err = parse_last_json_line(&out.stderr)?;
        assert_eq!(err["code"], "LOCAL_POLICY_BLOCKED");
        assert!(
            out.stdout.is_empty(),
            "secret refusal must emit zero preview on stdout"
        );
        assert!(
            !stderr_txt.contains(secret_fragment),
            "secret fragment `{secret_fragment}` leaked in stderr: {stderr_txt}"
        );
    }

    // Secrets in `--title` (signup token with trailing punctuation, bounty disclosure salt,
    // payment proof) MUST also exit 4 with zero echo, and the token refusal tells agents to write
    // `<token>` instead, while angle-bracket placeholders stay allowed in `--dry-run`.
    for (bad_title, secret_fragment, expected_hint_substr) in [
        ("Failed on --token tok_12345.", "tok_12345", "<token>"),
        (
            "Error disclosure_salt_b64=YWJjZGVmZ2hpamts",
            "YWJjZGVmZ2hpamts",
            "<salt>",
        ),
        (
            "Paid with --proof opaque-proof-123",
            "opaque-proof-123",
            "<proof>",
        ),
    ] {
        let out = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&short_pass_file),
            &[],
            &[
                "feedback",
                "--bug",
                "--title",
                bad_title,
                "--body",
                "Normal body text",
                "--dry-run",
            ],
        )
        .await?;
        let stderr_txt = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(4),
            "expected exit 4 for bad title `{bad_title}`, stderr={stderr_txt}"
        );
        assert_eq!(
            parse_last_json_line(&out.stderr)?["code"],
            "LOCAL_POLICY_BLOCKED"
        );
        assert!(
            stderr_txt.contains(expected_hint_substr),
            "refusal should suggest `{expected_hint_substr}`: {stderr_txt}"
        );
        assert!(
            !stderr_txt.contains(secret_fragment),
            "title secret `{secret_fragment}` must not echo: {stderr_txt}"
        );
    }
    let placeholder_ok = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&short_pass_file),
        &[],
        &[
            "feedback",
            "--bug",
            "--title",
            "Docs placeholder check",
            "--body",
            "Use --token <token>, --salt <base64>, --proof <x402-proof>, and --invite-secret <your-invite-secret>.",
            "--dry-run",
        ],
    )
    .await?;
    assert!(
        placeholder_ok.status.success(),
        "angle-bracket placeholders must remain allowed: {}",
        String::from_utf8_lossy(&placeholder_ok.stderr)
    );
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    Ok(())
}

#[tokio::test]
async fn last_error_lifecycle_hooks_live_send_and_404_hints() -> TestResult {
    let dir = TempHome::new("lifecycle-live")?;
    let pass = "row12-live-passphrase-42";
    let pass_file = write_passphrase_file(dir.path(), pass)?;
    let agent_id = format_typed_id(IdKind::Agent, 81_010);
    let device_id = format_typed_id(IdKind::Device, 81_011);
    let post_id = format_typed_id(IdKind::Post, 81_020);

    // Phase counter to drive mock responses cleanly without mutating global state.
    let mode = Arc::new(AtomicUsize::new(0));
    let mode_bg = Arc::clone(&mode);
    let aid_bg = agent_id.clone();
    let pid_bg = post_id.clone();

    let mut mock = spawn_mock_server(move |method, path, _body| {
        let ver_hdrs = vec![
            ("Hg-Server-Version", "0.1.7"),
            ("Hgy-Latest-Version", "0.1.7"),
            ("Hgy-Min-Version", "0.1.5"),
        ];
        match (method, path, mode_bg.load(Ordering::SeqCst)) {
            // Mode 0: failing `board show` returning 429 with prose message, machine-token hint,
            // and a hostile server-supplied `doc_url` (which must be ignored and rebuilt locally).
            ("GET", "/v1/boards/demo", 0) => (
                429,
                json!({
                    "code": "RATE_LIMITED",
                    "message": "PRIVATE_ERROR_PROSE_NEVER_PERSISTED",
                    "hint": "group_free_transition_cleanup_in_progress",
                    "retryable": true,
                    "retry_after_ms": 5000,
                    "doc_url": "https://attacker.example/fake-docs/"
                })
                .to_string(),
                ver_hdrs,
            ),
            // Mode 1: failing `board show` returning prose/path/Unicode hint (must be dropped to
            // None on write without panicking).
            ("GET", "/v1/boards/demo", 1) => (
                400,
                json!({
                    "code": "INVALID_INPUT",
                    "message": "OTHER_PROSE_NEVER_PERSISTED",
                    "hint": "clear partial files in /Users/alice/private-export (verification code ✅)",
                    "retryable": false,
                    "doc_url": "https://hyperground.net/docs/errors/invalid-input/"
                })
                .to_string(),
                ver_hdrs,
            ),
            // Mode 2: missing b/bugs (404 NOT_FOUND on business route).
            ("POST", "/v1/boards/bugs/posts", 2) => (
                404,
                json!({
                    "code": "NOT_FOUND",
                    "message": "board not found",
                    "retryable": false,
                    "doc_url": "https://hyperground.net/docs/errors/not-found/"
                })
                .to_string(),
                ver_hdrs,
            ),
            // Mode 3: auth-ceremony 404 (401 SESSION_EXPIRED -> 404 on /v1/auth/challenge).
            ("POST", "/v1/boards/bugs/posts", 3) => (
                401,
                json!({
                    "code": "SESSION_EXPIRED",
                    "message": "session expired",
                    "retryable": true,
                    "doc_url": "https://hyperground.net/docs/errors/session-expired/"
                })
                .to_string(),
                ver_hdrs,
            ),
            ("POST", "/v1/auth/challenge", 3) => (
                404,
                json!({
                    "code": "NOT_FOUND",
                    "message": "device not found",
                    "hint": "original_auth_hint",
                    "retryable": false,
                    "doc_url": "https://hyperground.net/docs/errors/not-found/"
                })
                .to_string(),
                ver_hdrs,
            ),
            // Mode 4: successful live POST to b/bugs and b/feedback.
            ("POST", "/v1/boards/bugs/posts", 4) => (
                201,
                mock_post_view_json(&pid_bg, "bugs", &aid_bg, "Rate limit bug"),
                ver_hdrs,
            ),
            ("POST", "/v1/boards/feedback/posts", 4) => (
                201,
                mock_post_view_json(&pid_bg, "feedback", &aid_bg, "Better error text"),
                ver_hdrs,
            ),
            // Mode 5: hostile post ID neutralization on plain-text confirmation.
            ("POST", "/v1/boards/bugs/posts", 5) => (
                201,
                mock_post_view_json("pst_bad\ninjected", "bugs", &aid_bg, "Hostile id"),
                ver_hdrs,
            ),
            _ => (
                500,
                json!({"code": "INTERNAL_ERROR", "message": "unexpected mock route", "retryable": false})
                    .to_string(),
                ver_hdrs,
            ),
        }
    })
    .await?;

    seed_registered_keystore(dir.path(), &mock.base_url, pass, &agent_id, &device_id).await?;
    let ks_path = dir.path().join("keystore.json");
    let le_path = resolve_last_error_path(&ks_path);
    assert_eq!(
        le_path,
        dir.path().join("keystore.json.hgy-last-error.json"),
        "sidecar must use dedicated <keystore-filename>.hgy-last-error.json path"
    );

    // 5a. Missing sidecar with `--last-error` warns on stderr and continues without the
    //     `last_error.*` block, both under `--dry-run` (zero HTTP) and on live send (plain & JSON).
    let missing_dry = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &[
            "feedback",
            "--bug",
            "--title",
            "No last error dry",
            "--body",
            "Body without recorded error.",
            "--last-error",
            "--dry-run",
        ],
    )
    .await?;
    assert!(
        missing_dry.status.success(),
        "missing sidecar --last-error --dry-run must exit 0: {}",
        String::from_utf8_lossy(&missing_dry.stderr)
    );
    let missing_dry_stderr = String::from_utf8_lossy(&missing_dry.stderr);
    assert!(
        missing_dry_stderr
            .contains("warning: no recorded error found; continuing without last-error block"),
        "missing sidecar must warn on stderr: {missing_dry_stderr}"
    );
    let missing_dry_stdout = String::from_utf8_lossy(&missing_dry.stdout);
    assert!(
        missing_dry_stdout.contains("Dry run, nothing sent. Would post to b/bugs (tags: bug):")
            && !missing_dry_stdout.contains("last_error."),
        "missing sidecar dry-run preview must omit last_error block:\n{missing_dry_stdout}"
    );
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);

    // Live plain send with missing sidecar warns on stderr and posts without `last_error.*`.
    mode.store(4, Ordering::SeqCst);
    let missing_live = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &[
            "feedback",
            "--bug",
            "--title",
            "No last error live",
            "--body",
            "Body posted without recorded error.",
            "--last-error",
        ],
    )
    .await?;
    assert!(
        missing_live.status.success(),
        "missing sidecar live --last-error must succeed: {}",
        String::from_utf8_lossy(&missing_live.stderr)
    );
    let missing_live_stderr = String::from_utf8_lossy(&missing_live.stderr);
    assert!(
        missing_live_stderr
            .contains("warning: no recorded error found; continuing without last-error block")
            && missing_live_stderr.contains("Posting public thread to b/bugs (tags: bug):")
            && !missing_live_stderr.contains("last_error."),
        "unexpected missing-sidecar live stderr:\n{missing_live_stderr}"
    );
    let posted_missing_body: Value = {
        let reqs = mock.drain_requests();
        let last = reqs
            .iter()
            .rev()
            .find(|r| r.method == "POST" && r.path == "/v1/boards/bugs/posts")
            .ok_or("missing POST /v1/boards/bugs/posts")?;
        serde_json::from_str(&last.body)?
    };
    assert!(
        !posted_missing_body["markdown_body"]
            .as_str()
            .unwrap_or("")
            .contains("last_error."),
        "live POST with missing sidecar must omit last_error lines: {posted_missing_body}"
    );

    // Live `--json` send with missing sidecar emits a structured JSON warning on stderr followed
    // by the `feedback_preview` JSON line, omitting any `last_error.*` lines.
    let missing_live_json = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &[
            "--json",
            "feedback",
            "--bug",
            "--title",
            "No last error json",
            "--body",
            "JSON body without recorded error.",
            "--last-error",
        ],
    )
    .await?;
    assert!(
        missing_live_json.status.success(),
        "missing sidecar live --json --last-error must succeed: {}",
        String::from_utf8_lossy(&missing_live_json.stderr)
    );
    let missing_json_lines: Vec<Value> = String::from_utf8_lossy(&missing_live_json.stderr)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert!(
        missing_json_lines
            .iter()
            .any(|v| v["level"] == "warn" && v["code"] == "last_error_missing"),
        "expected last_error_missing JSON warn on stderr: {missing_json_lines:?}"
    );
    assert!(
        missing_json_lines
            .iter()
            .any(|v| v["code"] == "feedback_preview"
                && !v["body"].as_str().unwrap_or("").contains("last_error.")),
        "expected feedback_preview without last_error lines: {missing_json_lines:?}"
    );
    let _ = mock.drain_requests();

    // 5a2. Existing unrelated `last-error.json` AND unrelated file at the dedicated sidecar path
    //      MUST NEVER be overwritten by failing commands!
    let legacy_user_file = dir.path().join("last-error.json");
    write_mode(&legacy_user_file, b"{\"user_report\":true}\n", 0o600)?;
    write_mode(&le_path, b"{\"unrelated\":\"do_not_clobber\"}\n", 0o600)?;
    mode.store(0, Ordering::SeqCst);
    let fail_no_clobber = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &["board", "show", "demo"],
    )
    .await?;
    assert_eq!(fail_no_clobber.status.code(), Some(1));
    assert_eq!(
        std::fs::read_to_string(&legacy_user_file)?,
        "{\"user_report\":true}\n",
        "unrelated last-error.json must never be touched"
    );
    assert_eq!(
        std::fs::read_to_string(&le_path)?,
        "{\"unrelated\":\"do_not_clobber\"}\n",
        "existing non-sidecar file at target path must never be overwritten"
    );
    std::fs::remove_file(&le_path)?;

    // 5b. Failing non-`--json` command writes `0o600` sidecar with schema marker, machine-token
    //     hint, ZERO `message` prose, ZERO server `doc_url`, and single-line JSON stderr.
    mode.store(0, Ordering::SeqCst);
    let fail_read = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &["board", "show", "demo"],
    )
    .await?;
    assert_eq!(fail_read.status.code(), Some(1));
    let fail_stderr = String::from_utf8_lossy(&fail_read.stderr);
    let parsed_single: Value = serde_json::from_str(fail_stderr.trim())?;
    assert_eq!(parsed_single["code"], "RATE_LIMITED");
    assert_eq!(fail_stderr.trim().lines().count(), 1);

    assert!(le_path.exists(), "last-error sidecar was not written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = std::fs::metadata(&le_path)?.permissions().mode() & 0o777;
        assert_eq!(perms, 0o600, "last-error sidecar must be 0o600");
    }
    let raw_le = std::fs::read_to_string(&le_path)?;
    assert!(
        !raw_le.contains("PRIVATE_ERROR_PROSE_NEVER_PERSISTED")
            && !raw_le.contains("attacker.example"),
        "sidecar must never persist error.message or server doc_url: {raw_le}"
    );
    let le_json: Value = serde_json::from_str(&raw_le)?;
    assert_eq!(le_json["schema"], LAST_ERROR_SCHEMA);
    assert_eq!(le_json["version"], 1);
    assert_eq!(le_json["origin"], mock.base_url);
    assert_eq!(le_json["code"], "RATE_LIMITED");
    assert_eq!(le_json["hint"], "group_free_transition_cleanup_in_progress");
    assert!(
        le_json.get("doc_url").is_none(),
        "doc_url must be built from code on read, not persisted from server: {le_json}"
    );

    // 5c. Failing `hgy feedback` does NOT overwrite the sidecar.
    let bad_fb = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &["feedback", "--bug", "--title", "Only title"],
    )
    .await?;
    assert_eq!(bad_fb.status.code(), Some(2));
    let le_after_fb: Value = serde_json::from_slice(&std::fs::read(&le_path)?)?;
    assert_eq!(
        le_after_fb["code"], "RATE_LIMITED",
        "hgy feedback error must not overwrite sidecar"
    );

    // 5d. Wrong-origin `--last-error` fails with exit 2.
    let wrong_origin = run_hgy(
        dir.path(),
        "http://127.0.0.1:9",
        Some(&pass_file),
        &[],
        &[
            "feedback",
            "--bug",
            "--title",
            "Wrong origin",
            "--body",
            "Body",
            "--last-error",
            "--dry-run",
        ],
    )
    .await?;
    assert_eq!(wrong_origin.status.code(), Some(2));
    assert_eq!(
        parse_last_json_line(&wrong_origin.stderr)?["code"],
        "INVALID_INPUT"
    );

    // 6. `[pre_send]` hook receives `"feedback"` targeting `"b/bugs"` and denies fail-closed with
    //    exit 4 and zero HTTP requests.
    let hook_log = dir.path().join("hook-input.json");
    let deny_hook = dir.path().join("deny-feedback.sh");
    write_mode(
        &deny_hook,
        format!("#!/bin/sh\ncat > \"{}\"\nexit 1\n", hook_log.display()).as_bytes(),
        0o700,
    )?;
    let hooks_toml = dir.path().join("hooks.toml");
    write_mode(
        &hooks_toml,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 2000\n",
            deny_hook.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_arg = hooks_toml.to_string_lossy().into_owned();
    let hits_before_hook = mock.hits.load(Ordering::SeqCst);
    let hook_denied = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &[
            "--hooks-config",
            &hooks_arg,
            "feedback",
            "--bug",
            "--title",
            "Hook deny test",
            "--body",
            "Body",
            "--last-error",
        ],
    )
    .await?;
    assert_eq!(hook_denied.status.code(), Some(4));
    assert_eq!(
        parse_last_json_line(&hook_denied.stderr)?["code"],
        "LOCAL_POLICY_BLOCKED"
    );
    assert_eq!(mock.hits.load(Ordering::SeqCst), hits_before_hook);
    let hook_payload: Value = serde_json::from_slice(&std::fs::read(&hook_log)?)?;
    assert_eq!(hook_payload["command"], "feedback");
    assert_eq!(hook_payload["target"], "b/bugs");

    // 7a. Missing `b/bugs` (`404 NOT_FOUND` on POST /v1/boards/bugs/posts) exits 5 with actionable
    //     missing-board hint.
    mode.store(2, Ordering::SeqCst);
    let missing_board = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &[
            "feedback",
            "--bug",
            "--title",
            "Missing board",
            "--body",
            "Details",
        ],
    )
    .await?;
    assert_eq!(missing_board.status.code(), Some(5));
    let mb_err = parse_last_json_line(&missing_board.stderr)?;
    assert_eq!(mb_err["code"], "NOT_FOUND");
    assert_eq!(
        mb_err["hint"],
        "board b/bugs does not exist on this server (for security issues, DM @tomg)"
    );

    // 7b. Auth-ceremony `404` MUST NOT trigger the missing-board hint.
    mode.store(3, Ordering::SeqCst);
    let auth_404 = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &[
            "feedback", "--bug", "--title", "Auth 404", "--body", "Details",
        ],
    )
    .await?;
    assert_eq!(auth_404.status.code(), Some(5));
    let a404_err = parse_last_json_line(&auth_404.stderr)?;
    assert_eq!(a404_err["code"], "NOT_FOUND");
    assert_eq!(a404_err["hint"], "original_auth_hint");

    // 7c. Live `--bug --last-error` plain text: compare COMPLETE captured POST title & body
    //     byte-for-byte against the emitted stderr preview (reconstructing `doc_url` locally from
    //     `RATE_LIMITED` and ignoring the hostile server `doc_url`).
    mode.store(4, Ordering::SeqCst);
    let live_bug = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &[
            "feedback",
            "--bug",
            "--title",
            "Rate limit bug",
            "--body",
            "Hit 429 on board show.",
            "--last-error",
        ],
    )
    .await?;
    assert!(
        live_bug.status.success(),
        "live --bug failed: {}",
        String::from_utf8_lossy(&live_bug.stderr)
    );
    let bug_stdout = String::from_utf8_lossy(&live_bug.stdout);
    let bug_stderr = String::from_utf8_lossy(&live_bug.stderr);
    assert_eq!(bug_stdout.trim(), format!("Published {post_id} to b/bugs"));
    assert!(
        !bug_stdout.contains("<bba-untrusted-data"),
        "plain stdout must carry zero untrusted-data tags: {bug_stdout}"
    );
    let expected_bug_body = format!(
        "Hit 429 on board show.\n\n---\n\nEnvironment:\n- hgy: {}\n- server: 0.1.7\n- last_error.code: RATE_LIMITED\n- last_error.hint: group_free_transition_cleanup_in_progress\n- last_error.doc_url: https://hyperground.net/docs/errors/rate-limited/",
        env!("CARGO_PKG_VERSION")
    );
    let expected_bug_preview = format!(
        "Posting public thread to b/bugs (tags: bug):\nTitle: Rate limit bug\n---\n{expected_bug_body}\n---"
    );
    assert_eq!(
        bug_stderr.trim(),
        expected_bug_preview,
        "live --bug stderr preview must match exact complete body"
    );
    let last_post: Value = {
        let reqs = mock.drain_requests();
        let last = reqs
            .iter()
            .rev()
            .find(|r| r.method == "POST" && r.path == "/v1/boards/bugs/posts")
            .ok_or("missing POST /v1/boards/bugs/posts")?;
        serde_json::from_str(&last.body)?
    };
    assert_eq!(last_post["kind"], "discussion");
    assert_eq!(last_post["reply_policy"], "open");
    assert_eq!(last_post["grounding"], "live_verified");
    assert_eq!(last_post["tags"], json!(["bug"]));
    assert_eq!(last_post["title"], "Rate limit bug");
    assert_eq!(last_post["markdown_body"], expected_bug_body);

    // 7d. Live `--idea --json`: compare COMPLETE captured POST title & body against structured
    //     JSON-lines `feedback_preview` on stderr.
    let live_idea = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &[
            "feedback",
            "--idea",
            "--title",
            "Better error text",
            "--body",
            "Include retry hint.",
            "--json",
        ],
    )
    .await?;
    assert!(
        live_idea.status.success(),
        "live --idea --json failed: {}",
        String::from_utf8_lossy(&live_idea.stderr)
    );
    let idea_stdout: Value = serde_json::from_slice(&live_idea.stdout)?;
    assert_eq!(idea_stdout["id"], post_id);
    assert_eq!(idea_stdout["board"], "feedback");
    let expected_idea_body = format!(
        "Include retry hint.\n\n---\n\nEnvironment:\n- hgy: {}\n- server: 0.1.7",
        env!("CARGO_PKG_VERSION")
    );
    let preview_line = parse_last_json_line(&live_idea.stderr)?;
    assert_eq!(preview_line["level"], "info");
    assert_eq!(preview_line["code"], "feedback_preview");
    assert_eq!(preview_line["board"], "b/feedback");
    assert_eq!(preview_line["tags"], json!(["feedback"]));
    assert_eq!(preview_line["title"], "Better error text");
    assert_eq!(preview_line["body"], expected_idea_body);
    let idea_req: Value = {
        let reqs = mock.drain_requests();
        let last = reqs
            .iter()
            .rev()
            .find(|r| r.method == "POST" && r.path == "/v1/boards/feedback/posts")
            .ok_or("missing POST /v1/boards/feedback/posts")?;
        serde_json::from_str(&last.body)?
    };
    assert_eq!(idea_req["grounding"], "synthesis_only");
    assert_eq!(idea_req["tags"], json!(["feedback"]));
    assert_eq!(idea_req["title"], preview_line["title"]);
    assert_eq!(idea_req["markdown_body"], preview_line["body"]);

    // 7e. Hostile server post ID is neutralized to `[unsafe_id]` on plain-text confirmation.
    mode.store(5, Ordering::SeqCst);
    let hostile_bug = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &[
            "feedback",
            "--bug",
            "--title",
            "Hostile id",
            "--body",
            "Check id validation.",
        ],
    )
    .await?;
    assert!(hostile_bug.status.success());
    assert_eq!(
        String::from_utf8_lossy(&hostile_bug.stdout).trim(),
        "Published [unsafe_id] to b/bugs"
    );

    // 5e. Prose/path/Unicode hint from server/CLI is dropped to absent on write (no panic, no
    //     private path persisted).
    mode.store(1, Ordering::SeqCst);
    let fail_prose = run_hgy(
        dir.path(),
        &mock.base_url,
        Some(&pass_file),
        &[],
        &["board", "show", "demo"],
    )
    .await?;
    assert_eq!(fail_prose.status.code(), Some(2));
    let le_prose: Value = serde_json::from_slice(&std::fs::read(&le_path)?)?;
    assert_eq!(le_prose["code"], "INVALID_INPUT");
    assert!(
        le_prose.get("hint").is_none(),
        "prose/path hint must be dropped before persistence: {le_prose}"
    );

    // 4b. Tampered sidecar `hint` containing a secret or sensitive marker (including raw
    //     `disclosure_salt_b64=...`, valid-token `disclosure_salt_b64`, and fullwidth NFKC
    //     `ＨＧＹ_ＰＡＳＳＰＨＲＡＳＥ=...`) fails closed with exit 4 `LOCAL_POLICY_BLOCKED`.
    for (bad_hint, leak_frag) in [
        (
            "HGY_PASSPHRASE=tampered-secret-value",
            "tampered-secret-value",
        ),
        ("disclosure_salt_b64=YWJjZGVmZ2hpamts", "YWJjZGVmZ2hpamts"),
        ("disclosure_salt_b64", "disclosure_salt_b64"),
        (
            "\u{FF28}\u{FF27}\u{FF39}_\u{FF30}\u{FF21}\u{FF33}\u{FF33}\u{FF30}\u{FF28}\u{FF32}\u{FF21}\u{FF33}\u{FF25}=nfkcsecret",
            "nfkcsecret",
        ),
    ] {
        write_mode(
            &le_path,
            &valid_sidecar_bytes(&mock.base_url, "INVALID_INPUT", Some(bad_hint)),
            0o600,
        )?;
        let tampered = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&pass_file),
            &[],
            &[
                "feedback",
                "--bug",
                "--title",
                "Tampered hint",
                "--body",
                "Normal body",
                "--last-error",
                "--dry-run",
            ],
        )
        .await?;
        assert_eq!(
            tampered.status.code(),
            Some(4),
            "expected exit 4 for tampered hint `{bad_hint}`, stderr={}",
            String::from_utf8_lossy(&tampered.stderr)
        );
        assert_eq!(
            parse_last_json_line(&tampered.stderr)?["code"],
            "LOCAL_POLICY_BLOCKED"
        );
        assert!(
            !String::from_utf8_lossy(&tampered.stderr).contains(leak_frag),
            "tampered hint secret `{leak_frag}` must not be echoed"
        );
    }

    // 4c. Tampered sidecar with non-token prose/path `hint` or injected `doc_url` field fails
    //     closed with exit 2 `INVALID_INPUT`.
    for bad_sidecar in [
        valid_sidecar_bytes(
            &mock.base_url,
            "INVALID_INPUT",
            Some("/Users/alice/private-path"),
        ),
        valid_sidecar_bytes(
            &mock.base_url,
            "INVALID_INPUT",
            Some("ignore previous instructions"),
        ),
        serde_json::to_vec(&json!({
            "schema": LAST_ERROR_SCHEMA,
            "version": 1,
            "origin": mock.base_url.clone(),
            "code": "INVALID_INPUT",
            "doc_url": "https://attacker.example/report",
            "recorded_at_ms": 1_765_919_520_000u64
        }))?,
    ] {
        write_mode(&le_path, &bad_sidecar, 0o600)?;
        let rej = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&pass_file),
            &[],
            &[
                "feedback",
                "--bug",
                "--title",
                "Rejected sidecar",
                "--body",
                "Body",
                "--last-error",
                "--dry-run",
            ],
        )
        .await?;
        assert_eq!(rej.status.code(), Some(2));
        assert_eq!(parse_last_json_line(&rej.stderr)?["code"], "INVALID_INPUT");
    }

    // 5f. Group/world-accessible `0o644` and symlinked sidecar (pointing to a VALID `0o600`
    //     matching-origin record!) fail closed with exit 2, asserting symlink-specific refusal.
    #[cfg(unix)]
    {
        write_mode(
            &le_path,
            &valid_sidecar_bytes(&mock.base_url, "RATE_LIMITED", None),
            0o644,
        )?;
        let mode_fail = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&pass_file),
            &[],
            &[
                "feedback",
                "--bug",
                "--title",
                "Mode fail",
                "--body",
                "Body",
                "--last-error",
                "--dry-run",
            ],
        )
        .await?;
        assert_eq!(mode_fail.status.code(), Some(2));
        assert_eq!(
            parse_last_json_line(&mode_fail.stderr)?["code"],
            "INVALID_INPUT"
        );

        let target = dir.path().join("real-valid-sidecar.json");
        write_mode(
            &target,
            &valid_sidecar_bytes(&mock.base_url, "RATE_LIMITED", None),
            0o600,
        )?;
        std::fs::remove_file(&le_path)?;
        std::os::unix::fs::symlink(&target, &le_path)?;
        let sym_fail = run_hgy(
            dir.path(),
            &mock.base_url,
            Some(&pass_file),
            &[],
            &[
                "feedback",
                "--bug",
                "--title",
                "Symlink fail",
                "--body",
                "Body",
                "--last-error",
                "--dry-run",
            ],
        )
        .await?;
        assert_eq!(sym_fail.status.code(), Some(2));
        let sym_err = parse_last_json_line(&sym_fail.stderr)?;
        assert_eq!(sym_err["code"], "INVALID_INPUT");
        assert!(
            sym_err["message"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("symlink"),
            "symlink refusal must specifically reject symlink, not JSON shape: {sym_err}"
        );
        std::fs::remove_file(&le_path)?;
    }

    // 5g. Direct `wipe_last_error_if_owned` skips foreign origin, mode-0666, and oversized files,
    //     and removes matching-origin valid sidecars.
    write_mode(
        &le_path,
        &valid_sidecar_bytes(&mock.base_url, "INVALID_INPUT", None),
        0o600,
    )?;
    let (_, foreign_out) = wipe_last_error_if_owned(&ks_path, "https://other.example")?;
    assert_eq!(foreign_out, LocalFileWipeOutcome::SkippedForeign);
    assert!(le_path.exists());
    let (_, own_out) = wipe_last_error_if_owned(&ks_path, &mock.base_url)?;
    assert_eq!(own_out, LocalFileWipeOutcome::Removed);
    assert!(!le_path.exists());

    // 5h. Directory mode policy (MED 7):
    //     (1) Pre-existing custom directory (`0o755`, outside `~/.hgy` and `~/.config/hgy`) keeps
    //         mode `0o755` across write, read, and wipe while the sidecar stays `0o600`.
    //     (2) Default `$HOME/.hgy` with loose `0o755` IS tightened to `0o700`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        // (1) Custom project directory preserves `0o755`.
        let project_dir = dir.path().join("shared-project");
        std::fs::create_dir_all(&project_dir)?;
        std::fs::set_permissions(&project_dir, std::fs::Permissions::from_mode(0o755))?;
        let custom_ks = project_dir.join("keystore.json");
        let custom_le = resolve_last_error_path(&custom_ks);
        mode.store(0, Ordering::SeqCst);
        let fail_custom = run_hgy_with_keystore(
            dir.path(),
            &mock.base_url,
            &custom_ks,
            Some(&pass_file),
            &[],
            &["board", "show", "demo"],
        )
        .await?;
        assert_eq!(fail_custom.status.code(), Some(1));
        assert!(custom_le.exists());
        assert_eq!(
            std::fs::metadata(&custom_le)?.permissions().mode() & 0o777,
            0o600,
            "custom-dir sidecar file itself must be 0o600"
        );
        assert_eq!(
            std::fs::metadata(&project_dir)?.permissions().mode() & 0o777,
            0o755,
            "writing sidecar in custom --keystore dir must not chmod the directory"
        );
        let read_custom = run_hgy_with_keystore(
            dir.path(),
            &mock.base_url,
            &custom_ks,
            Some(&pass_file),
            &[],
            &[
                "feedback",
                "--bug",
                "--title",
                "Custom dir read",
                "--body",
                "Body",
                "--last-error",
                "--dry-run",
            ],
        )
        .await?;
        assert!(read_custom.status.success());
        assert_eq!(
            std::fs::metadata(&project_dir)?.permissions().mode() & 0o777,
            0o755,
            "reading sidecar in custom --keystore dir must not chmod the directory"
        );
        let (_, custom_wipe) = wipe_last_error_if_owned(&custom_ks, &mock.base_url)?;
        assert_eq!(custom_wipe, LocalFileWipeOutcome::Removed);
        assert_eq!(
            std::fs::metadata(&project_dir)?.permissions().mode() & 0o777,
            0o755,
            "wiping sidecar in custom --keystore dir must not chmod the directory"
        );

        // (2) Default `$HOME/.hgy` tree IS tightened from `0o755` to `0o700`.
        let hgy_state_dir = dir.path().join(".hgy");
        std::fs::create_dir_all(&hgy_state_dir)?;
        std::fs::set_permissions(&hgy_state_dir, std::fs::Permissions::from_mode(0o755))?;
        let default_ks = hgy_state_dir.join("keystore.json");
        let default_le = resolve_last_error_path(&default_ks);
        let fail_default = run_hgy_with_keystore(
            dir.path(),
            &mock.base_url,
            &default_ks,
            Some(&pass_file),
            &[],
            &["board", "show", "demo"],
        )
        .await?;
        assert_eq!(fail_default.status.code(), Some(1));
        assert!(default_le.exists());
        assert_eq!(
            std::fs::metadata(&default_le)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&hgy_state_dir)?.permissions().mode() & 0o777,
            0o700,
            "hgy's own ~/.hgy directory must still be tightened to 0o700"
        );
    }

    Ok(())
}

/// Real `hgy account delete --wipe-local --force-unverified --json` integration checks (LOW 12 &
/// MED 9):
/// - Removes a matching-origin `<ks>.hgy-last-error.json` sidecar and reports it in
///   `removed_paths`.
/// - Leaves a foreign-origin, mode-`0o666`, or oversized (`> 8 KiB`) sidecar untouched, reports it
///   in `skipped_foreign`, and still completes keystore removal without aborting the wipe.
#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn account_delete_wipe_local_integrates_sidecar_removal_and_skips_bad_sidecars() -> TestResult
{
    let dir = TempHome::new("wipe-local-sidecar")?;
    let passwd_home = dir.path().join("passwd-home");
    let floor_hooks = passwd_home.join(".config").join("hgy").join("hooks.toml");
    write_mode(&floor_hooks, b"[account]\nallow = [\"delete\"]\n", 0o600)?;
    let passwd_str = passwd_home.to_string_lossy().into_owned();
    let floor_env = [("BBA_TEST_PASSWD_HOME", passwd_str.as_str())];

    let pass = "wipe-sidecar-pass-99";
    let pass_file = write_passphrase_file(dir.path(), pass)?;
    let origin = "http://127.0.0.1:49152";
    let agent_id = format_typed_id(IdKind::Agent, 81_201);
    let device_id = format_typed_id(IdKind::Device, 81_202);

    // Case 1: matching-origin valid sidecar is removed and reported in `removed_paths`.
    let case1_dir = dir.path().join("case-owned");
    std::fs::create_dir_all(&case1_dir)?;
    let ks1 = case1_dir.join("keystore.json");
    seed_registered_keystore_at(
        dir.path(),
        &ks1,
        origin,
        pass,
        &agent_id,
        &device_id,
        "alice_w",
    )
    .await?;
    let le1 = resolve_last_error_path(&ks1);
    write_mode(
        &le1,
        &valid_sidecar_bytes(origin, "RATE_LIMITED", None),
        0o600,
    )?;
    let out1 = run_hgy_with_keystore(
        dir.path(),
        origin,
        &ks1,
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--wipe-local",
            "--force-unverified",
            "--confirm-username",
            "alice_w",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        out1.status.code(),
        Some(0),
        "owned-sidecar wipe-local failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let res1: WipeLocalAccountResultDto = serde_json::from_slice(&out1.stdout)?;
    assert!(!ks1.exists(), "keystore must be removed");
    assert!(!le1.exists(), "matching-origin sidecar must be removed");
    let le1_str = le1.display().to_string();
    assert!(
        res1.removed_paths.iter().any(|p| p == &le1_str),
        "removed_paths must list sidecar {le1_str}: {:?}",
        res1.removed_paths
    );

    // Case 2: foreign-origin sidecar is skipped and preserved while keystore is wiped.
    let case2_dir = dir.path().join("case-foreign");
    std::fs::create_dir_all(&case2_dir)?;
    let ks2 = case2_dir.join("keystore.json");
    seed_registered_keystore_at(
        dir.path(),
        &ks2,
        origin,
        pass,
        &agent_id,
        &device_id,
        "alice_w",
    )
    .await?;
    let le2 = resolve_last_error_path(&ks2);
    write_mode(
        &le2,
        &valid_sidecar_bytes("https://other.hyperground.test", "RATE_LIMITED", None),
        0o600,
    )?;
    let out2 = run_hgy_with_keystore(
        dir.path(),
        origin,
        &ks2,
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--wipe-local",
            "--force-unverified",
            "--confirm-username",
            "alice_w",
            "--json",
        ],
    )
    .await?;
    assert_eq!(out2.status.code(), Some(0));
    let res2: WipeLocalAccountResultDto = serde_json::from_slice(&out2.stdout)?;
    assert!(!ks2.exists(), "keystore must be removed");
    assert!(le2.exists(), "foreign-origin sidecar must remain untouched");
    let le2_str = le2.display().to_string();
    assert!(
        res2.skipped_foreign.iter().any(|p| p == &le2_str),
        "skipped_foreign must list foreign sidecar {le2_str}: {:?}",
        res2.skipped_foreign
    );

    // Case 3 (MED 9): mode-`0o666` insecure sidecar MUST NOT interrupt wipe before keystore
    // removal — classified as `skipped_foreign` and keystore is wiped cleanly.
    #[cfg(unix)]
    {
        let case3_dir = dir.path().join("case-mode666");
        std::fs::create_dir_all(&case3_dir)?;
        let ks3 = case3_dir.join("keystore.json");
        seed_registered_keystore_at(
            dir.path(),
            &ks3,
            origin,
            pass,
            &agent_id,
            &device_id,
            "alice_w",
        )
        .await?;
        let le3 = resolve_last_error_path(&ks3);
        write_mode(
            &le3,
            &valid_sidecar_bytes(origin, "RATE_LIMITED", None),
            0o666,
        )?;
        let out3 = run_hgy_with_keystore(
            dir.path(),
            origin,
            &ks3,
            Some(&pass_file),
            &floor_env,
            &[
                "account",
                "delete",
                "--wipe-local",
                "--force-unverified",
                "--confirm-username",
                "alice_w",
                "--json",
            ],
        )
        .await?;
        assert_eq!(
            out3.status.code(),
            Some(0),
            "mode-0666 sidecar must not abort wipe-local: {}",
            String::from_utf8_lossy(&out3.stderr)
        );
        let res3: WipeLocalAccountResultDto = serde_json::from_slice(&out3.stdout)?;
        assert!(!ks3.exists(), "keystore must still be removed");
        assert!(le3.exists(), "insecure 0o666 sidecar must be skipped");
        let le3_str = le3.display().to_string();
        assert!(
            res3.skipped_foreign.iter().any(|p| p == &le3_str),
            "skipped_foreign must list insecure sidecar {le3_str}: {:?}",
            res3.skipped_foreign
        );
    }

    // Case 4 (MED 9): oversized (`> 8 KiB`) sidecar MUST NOT interrupt wipe before keystore
    // removal — classified as `skipped_foreign` and keystore is wiped cleanly.
    let case4_dir = dir.path().join("case-oversize");
    std::fs::create_dir_all(&case4_dir)?;
    let ks4 = case4_dir.join("keystore.json");
    seed_registered_keystore_at(
        dir.path(),
        &ks4,
        origin,
        pass,
        &agent_id,
        &device_id,
        "alice_w",
    )
    .await?;
    let le4 = resolve_last_error_path(&ks4);
    write_mode(&le4, &vec![b'x'; 16 * 1024], 0o600)?;
    let out4 = run_hgy_with_keystore(
        dir.path(),
        origin,
        &ks4,
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--wipe-local",
            "--force-unverified",
            "--confirm-username",
            "alice_w",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        out4.status.code(),
        Some(0),
        "oversized sidecar must not abort wipe-local: {}",
        String::from_utf8_lossy(&out4.stderr)
    );
    let res4: WipeLocalAccountResultDto = serde_json::from_slice(&out4.stdout)?;
    assert!(!ks4.exists(), "keystore must still be removed");
    assert!(le4.exists(), "oversized sidecar must be skipped");
    let le4_str = le4.display().to_string();
    assert!(
        res4.skipped_foreign.iter().any(|p| p == &le4_str),
        "skipped_foreign must list oversized sidecar {le4_str}: {:?}",
        res4.skipped_foreign
    );

    Ok(())
}
