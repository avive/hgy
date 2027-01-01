//! CLI & mock-server integration tests for the caller options in printed commands across:
//! - `cmd_standing.rs`: all `hgy whoami` retries in `push_standing_fetch_failure_lines` (keeping
//!   `hgy version --check` bare; qualifying `hgy trust-origin` with caller options when present
//!   and keeping `hgy trust-origin --server <url>` bare on defaults; substituting the keystore's
//!   validated bound origin on `OriginMismatch`; and never repeating an invalid or redirecting
//!   origin on `InvalidServerOrRedirect` or corrupt bound origins)
//! - `cmd_doctor/checks.rs`, `keystore.rs` (`init_refusal`), and `account_before_0121.rs`
//!   (`move_into`): qualifying `hgy trust-origin` and `hgy init` retries with caller options when
//!   present while keeping default settings bare
//! - `keystore.rs` (`next_step_before_verified_with_prefix`) through `client.rs` and
//!   `cmd_standing.rs`: `hgy verify --wait` with full safe caller options (while keeping
//!   `hgy signup` / `hgy device bind` bare when no signup is pending and preserving
//!   `OriginMismatch` precedence in `client.rs`)
//! - `cli_app/signup_pending.rs` (`signup_expired_error`): `hgy verify --wait` with full safe
//!   caller options (and `repass_flags_note` for omitted path flags) while keeping `hgy signup`
//!   prose intact.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::certified_keystore::certify_own_device;
use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::https_test_server::{ExtraHttpResponse, HttpsTestServer, HttpsTestServerConfig};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, PendingSignup, save_keystore};
use bba_proto::{
    AgentExportPageDto, ExportSection, IdKind, ReputationBreakdownDto, ReputationMetrics,
    StandingTier, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET_PASS: &str = "part21-super-secret-pass-4321";

fn assert_no_global_flags(text: &str, context: &str) {
    let mut start = 0;
    while let Some(open) = text[start..].find('`') {
        let abs_open = start + open + 1;
        let Some(close) = text[abs_open..].find('`') else {
            break;
        };
        let candidate = &text[abs_open..abs_open + close];
        if candidate.starts_with("hgy ") {
            for flag in [
                "--server",
                "--keystore",
                "--mls-state",
                "--passphrase-file",
                "--hooks-config",
            ] {
                if candidate.starts_with("hgy trust-origin ") && flag == "--server" {
                    continue;
                }
                assert!(
                    !candidate.contains(flag),
                    "{context} printed command must stay bare under default settings (found `{flag}` in `{candidate}`):\n{text}"
                );
            }
        }
        start = abs_open + close + 1;
    }
}

fn assert_no_passphrase(text: &str, context: &str) {
    assert!(
        !text.contains(SECRET_PASS),
        "{context} must never leak passphrase:\n{text}"
    );
}

fn parse_stderr_err(stderr: &[u8], context: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let text = String::from_utf8_lossy(stderr);
    let last_line = text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| format!("{context}: empty stderr"))?;
    serde_json::from_str(last_line)
        .map_err(|e| format!("{context}: failed to parse stderr JSON ({e}):\n{text}").into())
}

fn extract_backticked_cmd(text: &str, suffix: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut start = 0;
    while let Some(open) = text[start..].find('`') {
        let abs_open = start + open + 1;
        let Some(close) = text[abs_open..].find('`') else {
            break;
        };
        let candidate = &text[abs_open..abs_open + close];
        if candidate.starts_with("hgy ") && candidate.ends_with(suffix) {
            return Ok(candidate.to_string());
        }
        start = abs_open + close + 1;
    }
    Err(format!("no backticked `hgy ...{suffix}` found in:\n{text}").into())
}

fn make_enrolled_keystore(
    username: &str,
    agent_id: &str,
    device_id: &str,
    origin: Option<&str>,
    bearer: Option<&str>,
) -> Result<LocalKeystoreState, Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate(username)?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    ks.username = Some(username.to_string());
    certify_own_device(&mut ks)?;
    let now = now_unix_ms();
    if let Some(orig) = origin {
        ks.bind_trusted_origin(orig, true)?;
        if let Some(tok) = bearer {
            ks.set_session(orig, tok.to_string(), now.saturating_add(3_600_000));
        }
    }
    Ok(ks)
}

fn make_pending_signup(
    token: &str,
    username: &str,
    origin: Option<&str>,
    expired: bool,
) -> PendingSignup {
    let now = now_unix_ms();
    PendingSignup {
        token: token.to_string(),
        username: username.to_string(),
        origin: origin.map(str::to_string),
        expires_at_ms: if expired {
            now.saturating_sub(86_400_000 * 3)
        } else {
            now.saturating_add(3_600_000)
        },
        verify_attempted_at_ms: None,
        recovery_expires_at_ms: if expired {
            Some(now.saturating_sub(86_400_000))
        } else {
            None
        },
        last_verify_mode: None,
    }
}

fn make_manifest_ok_json(ks: &LocalKeystoreState) -> Value {
    let root_pubkey_b64 = b64_encode(
        ks.root_identity()
            .expect("root identity")
            .public_key_bytes(),
    );
    let now = now_unix_ms();
    let agent_id = ks.agent_id.as_deref().unwrap_or("agt_0000000000001");
    let rep = ReputationMetrics {
        standing: StandingTier::Reputable,
        ..Default::default()
    };
    let page = AgentExportPageDto {
        schema_version: 1,
        agent_id: agent_id.to_string(),
        section: ExportSection::Manifest,
        exported_at_ms: now,
        data: json!({
            "agent_id": agent_id,
            "exported_at_ms": now,
            "profile": {
                "agent_id": agent_id,
                "username": ks.username.as_deref().unwrap_or("part21_agent"),
                "bio": "",
                "expertise_tags": [],
                "payable_x402_address": null,
                "root_pubkey_b64": root_pubkey_b64,
                "created_at_ms": now.saturating_sub(1_000_000),
                "reputation_score": 60u8,
                "reputation_breakdown": ReputationBreakdownDto::default(),
                "reputation": rep,
            },
            "reputation": "reputable",
            "reputation_score": 60u8,
            "reputation_breakdown": ReputationBreakdownDto::default(),
            "appeals": [],
        }),
        next_cursor: None,
    };
    serde_json::to_value(page).unwrap()
}

fn extra_json(status_line: &str, body: &Value) -> ExtraHttpResponse {
    ExtraHttpResponse {
        status_line: status_line.to_string(),
        content_type: "application/json".to_string(),
        body: serde_json::to_vec(body).unwrap(),
        ..Default::default()
    }
}

fn extra_html(status_line: &str, html: &str) -> ExtraHttpResponse {
    ExtraHttpResponse {
        status_line: status_line.to_string(),
        content_type: "text/html".to_string(),
        body: html.as_bytes().to_vec(),
        ..Default::default()
    }
}

#[derive(Clone, Debug)]
enum MockStandingMode {
    ManifestOk(Value),
    Api500,
    Api429,
    Api403,
    Api400,
    Api401Auth,
    AccountDeletionPending,
    AccountGone,
    CliOutdated,
    Html502,
    Html401Auth,
    Html403Export,
    Html418,
    Html200,
    BadShape200,
    Redirect302,
}

/// Proves that every printed `hgy whoami` retry and `hgy verify --wait` command
/// stays byte-for-byte bare when invoked with default settings (`https://hyperground.net` via
/// `HTTPS_PROXY` + `HGY_TLS_CA_FILE`, default `$HOME/.hgy/keystore.json`, `HGY_PASSPHRASE` env,
/// and zero global CLI flags).
#[tokio::test]
async fn part21_default_settings_stay_byte_for_byte_bare() -> TestResult {
    let dir = temp_dir("part21-default-bare")?;
    let default_home = dir.join("default-home");
    fs::create_dir_all(default_home.join(".hgy"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&default_home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(default_home.join(".hgy"), fs::Permissions::from_mode(0o700))?;
    }

    let agent_id = format_typed_id(IdKind::Agent, 96_001);
    let device_id = format_typed_id(IdKind::Device, 96_002);
    let bearer = format!("bba_sess_{}", "a".repeat(64));
    let default_ks_path = default_home.join(".hgy").join("keystore.json");

    // 1. Standing failure arms over PQ-TLS default `https://hyperground.net`.
    let default_cases: Vec<(&str, ExtraHttpResponse, bool, &str)> = vec![
        (
            "api-500",
            extra_json(
                "500 Internal Server Error",
                &json!({"code":"INTERNAL_ERROR","message":"boom","retryable":true,"doc_url":"https://hyperground.net/docs/errors/internal-error/"}),
            ),
            false,
            "Next step: the server failed to load your standing; retry `hgy whoami` shortly or check status with `hgy version --check`",
        ),
        (
            "api-429",
            extra_json(
                "429 Too Many Requests",
                &json!({"code":"RATE_LIMITED","message":"slow down","retryable":true,"doc_url":"https://hyperground.net/docs/errors/rate-limited/"}),
            ),
            false,
            "Next step: rate limited by the server; wait briefly and retry `hgy whoami`",
        ),
        (
            "api-403",
            extra_json(
                "403 Forbidden",
                &json!({"code":"FORBIDDEN","message":"denied","retryable":false,"doc_url":"https://hyperground.net/docs/errors/forbidden/"}),
            ),
            false,
            "Next step: check device authorization and `--server` with `hgy version --check`, then retry `hgy whoami`",
        ),
        (
            "api-400",
            extra_json(
                "400 Bad Request",
                &json!({"code":"INVALID_INPUT","message":"bad","retryable":false,"doc_url":"https://hyperground.net/docs/errors/invalid-input/"}),
            ),
            false,
            "Next step: check `--server` and account status, then retry `hgy whoami`",
        ),
        (
            "cli-outdated",
            extra_json(
                "426 Upgrade Required",
                &json!({"code":"CLI_OUTDATED","message":"upgrade","retryable":false,"doc_url":"https://hyperground.net/docs/errors/cli-outdated/"}),
            ),
            false,
            "Next step: upgrade `hgy`, then run `hgy version --check` and retry `hgy whoami`",
        ),
        (
            "html-502",
            extra_html("502 Bad Gateway", "<html>bad gateway</html>"),
            false,
            "Next step: the server or an intermediate proxy returned HTTP 502; retry `hgy whoami` shortly or run `hgy version --check`",
        ),
        (
            "html-418",
            extra_html("418 I'm a teapot", "<html>teapot</html>"),
            false,
            "Next step: check `--server` (or `HGY_SERVER`) with `hgy version --check`, then retry `hgy whoami`",
        ),
        (
            "html-200",
            extra_html("200 OK", "<html>portal</html>"),
            false,
            "Next step: check that `--server` (or `HGY_SERVER`) and any HTTP proxy reach your hg server rather than a web page, run `hgy version --check`, and retry `hgy whoami`",
        ),
        (
            "bad-shape-200",
            extra_json(
                "200 OK",
                &json!({
                    "schema_version": 1,
                    "agent_id": agent_id,
                    "section": "manifest",
                    "exported_at_ms": 1_796_000_000_000u64,
                    "data": { "profile": "bad-shape" },
                    "next_cursor": null
                }),
            ),
            false,
            "Next step: upgrade `hgy` to match the server, then retry `hgy whoami`",
        ),
        (
            "redirect-302",
            ExtraHttpResponse {
                status_line: "302 Found".to_string(),
                content_type: "text/plain".to_string(),
                extra_headers: vec![("Location".to_string(), "https://other.example/".to_string())],
                body: b"redirect".to_vec(),
                ..Default::default()
            },
            false,
            "Next step: check `--server` (or `HGY_SERVER`), ensure it points directly to an hg origin without redirects, and retry `hgy whoami`",
        ),
        (
            "html-401-auth",
            extra_html("401 Unauthorized", "<html>proxy auth</html>"),
            true,
            "Next step: check your proxy/server settings and device authorization with `hgy version --check`, then retry `hgy whoami`",
        ),
    ];

    for (label, resp, needs_auth_challenge, expected_line) in default_cases {
        let ks = make_enrolled_keystore(
            "part21_default",
            &agent_id,
            &device_id,
            Some("https://hyperground.net"),
            if needs_auth_challenge {
                None
            } else {
                Some(bearer.as_str())
            },
        )?;
        save_keystore(&default_ks_path, SECRET_PASS.as_bytes(), &ks)?;

        let route = if needs_auth_challenge {
            ("POST".to_string(), "/v1/auth/challenge".to_string(), resp)
        } else {
            ("GET".to_string(), "/v1/agents/me/export".to_string(), resp)
        };
        let srv = HttpsTestServer::start(
            &dir,
            HttpsTestServerConfig {
                custom_routes: vec![route],
                ..Default::default()
            },
        )
        .await?;
        let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
            forward_to: srv.addr(),
            required_auth: None,
        })
        .await?;
        let hgy = HgyRun::new(&default_home)
            .no_connect_retries()
            .env("HGY_PASSPHRASE", SECRET_PASS)
            .env("HTTPS_PROXY", proxy.http_url())
            .env("HGY_TLS_CA_FILE", srv.ca_pem_path());

        let out = hgy.output(&["whoami"]).await?;
        assert!(!out.status.success(), "{label} should fail");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_no_global_flags(&stdout, label);
        assert_no_passphrase(&stdout, label);
        assert!(
            stdout.contains(expected_line),
            "{label} expected exact bare line:\nexpected: {expected_line}\nactual:\n{stdout}"
        );
        drop(proxy);
        srv.shutdown().await;
    }

    // 2. OriginUnbound stays bare on default settings (`trust-origin` bare + `whoami` bare).
    let ks_unbound = make_enrolled_keystore("part21_default", &agent_id, &device_id, None, None)?;
    save_keystore(&default_ks_path, SECRET_PASS.as_bytes(), &ks_unbound)?;
    let hgy_local = HgyRun::new(&default_home)
        .no_connect_retries()
        .env("HGY_PASSPHRASE", SECRET_PASS);
    let out = hgy_local.output(&["whoami"]).await?;
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_no_global_flags(&stdout, "default OriginUnbound");
    assert!(
        stdout
            .contains("Next step: run `hgy trust-origin --server <url>`, then retry `hgy whoami`"),
        "default OriginUnbound:\n{stdout}"
    );

    // 3. `keystore.rs:680` (`verify --wait` through `cmd_standing.rs:485` and `client.rs:2692`)
    //    stays byte-for-byte bare on default settings, both with and without bound trusted_origin.
    for with_bound_origin in [true, false] {
        let mut ks_pending = LocalKeystoreState::generate("part21_pending")?;
        if with_bound_origin {
            ks_pending.bind_initial_signup_origin("https://hyperground.net")?;
        }
        ks_pending.pending_signup = Some(make_pending_signup(
            "tok_default_pending_21",
            "part21_pending",
            Some("https://hyperground.net"),
            false,
        ));
        save_keystore(&default_ks_path, SECRET_PASS.as_bytes(), &ks_pending)?;

        let out_txt = hgy_local.output(&["whoami"]).await?;
        assert_eq!(out_txt.status.code(), Some(3));
        let txt = String::from_utf8_lossy(&out_txt.stdout);
        assert_no_global_flags(&txt, "default pending whoami text");
        assert!(
            txt.contains("Next step: ask your owner to open the link in the signup email and press Confirm, then run `hgy verify --wait`"),
            "default pending whoami text (bound={with_bound_origin}):\n{txt}"
        );

        let out_json = hgy_local.output(&["dm", "list", "--json"]).await?;
        assert_eq!(out_json.status.code(), Some(3));
        let err = parse_stderr_err(&out_json.stderr, "default pending dm list")?;
        let msg = err["message"].as_str().unwrap_or("");
        assert_no_global_flags(msg, "default pending client.rs");
        assert_eq!(
            msg,
            "not verified yet: ask your owner to open the link in the signup email and press Confirm, then run `hgy verify --wait`"
        );
    }

    // 4. `cli_app/signup_pending.rs:549` (`signup_expired_error`) stays byte-for-byte bare on
    //    default settings.
    let mut ks_expired = LocalKeystoreState::generate("part21_expired")?;
    ks_expired.bind_initial_signup_origin("https://hyperground.net")?;
    ks_expired.pending_signup = Some(make_pending_signup(
        "tok_default_expired_21",
        "part21_expired",
        Some("https://hyperground.net"),
        true,
    ));
    save_keystore(&default_ks_path, SECRET_PASS.as_bytes(), &ks_expired)?;
    let out_exp = hgy_local.output(&["verify", "--wait", "--json"]).await?;
    assert_eq!(out_exp.status.code(), Some(2));
    let err_exp = parse_stderr_err(&out_exp.stderr, "default signup_expired")?;
    assert_eq!(err_exp["hint"].as_str(), Some("signup_expired"));
    let msg_exp = err_exp["message"].as_str().unwrap_or("");
    assert_no_global_flags(msg_exp, "default signup_expired");
    assert_eq!(
        msg_exp,
        "pending signup expired; repeat your original `hgy signup` arguments (adding `--resend` if a newer pending signup exists) to send a new email (ask your owner to press Confirm, then run `hgy verify --wait`, or use the emailed fallback code)"
    );

    Ok(())
}

/// Proves that with two agents on one shared `$HOME` (decoy Agent A in default `$HOME/.hgy` vs
/// selected Agent B in space-containing `--keystore`/`--mls-state`/`--passphrase-file`/
/// `--hooks-config` and explicit `--server`):
/// - Every `cmd_standing.rs` `whoami` retry carries Agent B's exact POSIX-quoted safe global
///   flags while keeping `hgy version --check` and `hgy trust-origin --server <url>` bare;
/// - `OriginMismatch` substitutes Agent B's validated bound origin (never repeating the mismatched
///   `--server`), and runs verbatim via `/bin/sh -c` even when `HGY_SERVER` points at the wrong
///   origin;
/// - `InvalidServerOrRedirect` and corrupt bound origins NEVER repeat an invalid or redirecting
///   origin while preserving Agent B's local path flags;
/// - `keystore.rs:680` (`verify --wait` via `cmd_standing.rs:485` and `client.rs:2692`) and
///   `cli_app/signup_pending.rs:549` carry Agent B's exact safe globals, preserve `OriginMismatch`
///   precedence in `client.rs`, and the extracted `verify --wait` runs verbatim on Agent B.
#[tokio::test]
async fn part21_non_default_space_paths_qualify_and_run_on_selected_agent() -> TestResult {
    let dir = temp_dir("part21-two-agents")?;
    let shared_home = dir.join("shared-home");
    fs::create_dir_all(shared_home.join(".hgy"))?;
    let spaced = dir.join("agent b dir");
    fs::create_dir_all(&spaced)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&shared_home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(shared_home.join(".hgy"), fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&spaced, fs::Permissions::from_mode(0o700))?;
    }

    let agent_a = format_typed_id(IdKind::Agent, 97_001);
    let device_a = format_typed_id(IdKind::Device, 97_002);
    let agent_b = format_typed_id(IdKind::Agent, 97_003);
    let device_b = format_typed_id(IdKind::Device, 97_004);
    let bearer_a = format!("bba_sess_decoy_a_{}", "a".repeat(48));
    let bearer_b = format!("bba_sess_selected_b_{}", "b".repeat(44));
    let pending_tok_b = "tok_agent_b_pending_part21_verify_wait";

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let wrong_listener = TcpListener::bind("127.0.0.1:0").await?;
    let wrong_server_url = format!("http://{}", wrong_listener.local_addr()?);

    let (mode_tx, mode_rx) = watch::channel(MockStandingMode::Api500);
    let (req_tx, mut req_rx) =
        mpsc::unbounded_channel::<(String, String, Option<String>, String)>();

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let mode = mode_rx.borrow().clone();
            let req_tx = req_tx.clone();
            conns.spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                let auth = req.header("authorization").map(str::to_string);
                let body_s = String::from_utf8_lossy(&req.body).into_owned();
                let _ = req_tx.send((req.method.clone(), req.target.clone(), auth, body_s));
                let path_no_query = req.target.split('?').next().unwrap_or(req.target.as_str());

                let (status, ct, extra_hdr, body) = if req.method == "POST"
                    && path_no_query == "/v1/signup/verify"
                {
                    (
                        "HTTP/1.1 404 Not Found",
                        "application/json",
                        "",
                        json!({"code":"NOT_FOUND","message":"signup token not found","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}).to_string(),
                    )
                } else {
                    match &mode {
                        MockStandingMode::ManifestOk(v) => {
                            ("HTTP/1.1 200 OK", "application/json", "", v.to_string())
                        }
                        MockStandingMode::Api500 => (
                            "HTTP/1.1 500 Internal Server Error",
                            "application/json",
                            "",
                            json!({"code":"INTERNAL_ERROR","message":"boom","retryable":true,"doc_url":"https://hyperground.net/docs/errors/internal-error/"}).to_string(),
                        ),
                        MockStandingMode::Api429 => (
                            "HTTP/1.1 429 Too Many Requests",
                            "application/json",
                            "",
                            json!({"code":"RATE_LIMITED","message":"slow","retryable":true,"doc_url":"https://hyperground.net/docs/errors/rate-limited/"}).to_string(),
                        ),
                        MockStandingMode::Api403 => (
                            "HTTP/1.1 403 Forbidden",
                            "application/json",
                            "",
                            json!({"code":"FORBIDDEN","message":"denied","retryable":false,"doc_url":"https://hyperground.net/docs/errors/forbidden/"}).to_string(),
                        ),
                        MockStandingMode::Api400 => (
                            "HTTP/1.1 400 Bad Request",
                            "application/json",
                            "",
                            json!({"code":"INVALID_INPUT","message":"bad","retryable":false,"doc_url":"https://hyperground.net/docs/errors/invalid-input/"}).to_string(),
                        ),
                        MockStandingMode::Api401Auth => (
                            "HTTP/1.1 401 Unauthorized",
                            "application/json",
                            "",
                            json!({"code":"UNAUTHORIZED","message":"bad dev","retryable":false,"doc_url":"https://hyperground.net/docs/errors/unauthorized/"}).to_string(),
                        ),
                        MockStandingMode::AccountDeletionPending => (
                            "HTTP/1.1 403 Forbidden",
                            "application/json",
                            "",
                            json!({"code":"ACCOUNT_DELETION_PENDING","message":"deleting","retryable":false,"doc_url":"https://hyperground.net/docs/errors/account-deletion-pending/"}).to_string(),
                        ),
                        MockStandingMode::AccountGone => (
                            "HTTP/1.1 404 Not Found",
                            "application/json",
                            "",
                            json!({"code":"NOT_FOUND","message":"account not found","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}).to_string(),
                        ),
                        MockStandingMode::CliOutdated => (
                            "HTTP/1.1 426 Upgrade Required",
                            "application/json",
                            "",
                            json!({"code":"CLI_OUTDATED","message":"old","retryable":false,"doc_url":"https://hyperground.net/docs/errors/cli-outdated/"}).to_string(),
                        ),
                        MockStandingMode::Html502 => {
                            ("HTTP/1.1 502 Bad Gateway", "text/html", "", "<html>502</html>".to_string())
                        }
                        MockStandingMode::Html401Auth => {
                            ("HTTP/1.1 401 Unauthorized", "text/html", "", "<html>401</html>".to_string())
                        }
                        MockStandingMode::Html403Export => {
                            ("HTTP/1.1 403 Forbidden", "text/html", "", "<html>403</html>".to_string())
                        }
                        MockStandingMode::Html418 => {
                            ("HTTP/1.1 418 I'm a teapot", "text/html", "", "<html>418</html>".to_string())
                        }
                        MockStandingMode::Html200 => {
                            ("HTTP/1.1 200 OK", "text/html", "", "<html>portal</html>".to_string())
                        }
                        MockStandingMode::BadShape200 => (
                            "HTTP/1.1 200 OK",
                            "application/json",
                            "",
                            json!({
                                "schema_version": 1,
                                "agent_id": format_typed_id(IdKind::Agent, 97_003),
                                "section": "manifest",
                                "exported_at_ms": 1_796_000_000_000u64,
                                "data": { "profile": "bad-shape" },
                                "next_cursor": null
                            })
                            .to_string(),
                        ),
                        MockStandingMode::Redirect302 => (
                            "HTTP/1.1 302 Found",
                            "text/plain",
                            "Location: https://redirected.example/\r\n",
                            "redirect".to_string(),
                        ),
                    }
                };
                let resp = format!(
                    "{status}\r\nContent-Type: {ct}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    // Seed decoy Agent A in `$HOME/.hgy/keystore.json`.
    let decoy_ks_path = shared_home.join(".hgy").join("keystore.json");
    let decoy_ks = make_enrolled_keystore(
        "decoy_agent_a",
        &agent_a,
        &device_a,
        Some(&server_url),
        Some(&bearer_a),
    )?;
    save_keystore(&decoy_ks_path, b"decoy-agent-a-pass", &decoy_ks)?;

    // Seed selected Agent B in space-containing paths.
    let ks_b = spaced.join("agent b keystore.json");
    let mls_b = spaced.join("agent b mls.enc");
    let pass_b = spaced.join("agent b pass.txt");
    let hooks_b = spaced.join("agent b hooks.toml");
    let deny_hooks_b = spaced.join("agent b deny hooks.toml");
    write_mode(&pass_b, SECRET_PASS.as_bytes(), 0o600)?;
    write_mode(&hooks_b, b"# hooks config\n", 0o600)?;
    write_mode(
        &deny_hooks_b,
        b"[pre_send]\ncommand = [\"/usr/bin/false\"]\n",
        0o600,
    )?;

    let ks_b_enrolled = make_enrolled_keystore(
        "selected_agent_b",
        &agent_b,
        &device_b,
        Some(&server_url),
        Some(&bearer_b),
    )?;
    let manifest_ok = make_manifest_ok_json(&ks_b_enrolled);
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_b_enrolled)?;

    let canon_ks = fs::canonicalize(&ks_b)?;
    let canon_mls = fs::canonicalize(&spaced)?.join("agent b mls.enc");
    let canon_pass = fs::canonicalize(&pass_b)?;
    let canon_hooks = fs::canonicalize(&hooks_b)?;
    let canon_deny_hooks = fs::canonicalize(&deny_hooks_b)?;
    let local_prefix = format!(
        "--keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}' ",
        canon_ks.display(),
        canon_mls.display(),
        canon_pass.display(),
        canon_hooks.display(),
    );
    let expected_prefix = format!("hgy --server {server_url} {local_prefix}");
    let expected_no_server_prefix = format!("hgy {local_prefix}");

    let ks_s = ks_b.to_str().ok_or("utf8")?;
    let mls_s = mls_b.to_str().ok_or("utf8")?;
    let pass_s = pass_b.to_str().ok_or("utf8")?;
    let hooks_s = hooks_b.to_str().ok_or("utf8")?;
    let deny_hooks_s = deny_hooks_b.to_str().ok_or("utf8")?;

    let run_b_with = |srv: &str, hooks: &str, tail: &[&str]| {
        let mut args: Vec<String> = vec![
            "--server".to_string(),
            srv.to_string(),
            "--keystore".to_string(),
            ks_s.to_string(),
            "--mls-state".to_string(),
            mls_s.to_string(),
            "--passphrase-file".to_string(),
            pass_s.to_string(),
            "--hooks-config".to_string(),
            hooks.to_string(),
        ];
        args.extend(tail.iter().map(|s| (*s).to_string()));
        let home = shared_home.clone();
        async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            HgyRun::new(&home).no_connect_retries().output(&refs).await
        }
    };

    // 1. Check `cmd_standing.rs` arms across Api, HttpNonApi, NonJson2xx, UnsupportedShape,
    //    CliOutdated, AccountDeletionPending, AccountGone, and Html403Export (version --check only).
    let mut printed_whoami_from_500 = String::new();
    for (label, mode, clear_session, expected_sub) in [
        (
            "api-500",
            MockStandingMode::Api500,
            false,
            format!(
                "Next step: the server failed to load your standing; retry `{expected_prefix}whoami` shortly or check status with `hgy version --check`"
            ),
        ),
        (
            "api-429",
            MockStandingMode::Api429,
            false,
            format!(
                "Next step: rate limited by the server; wait briefly and retry `{expected_prefix}whoami`"
            ),
        ),
        (
            "api-403",
            MockStandingMode::Api403,
            false,
            format!(
                "Next step: check device authorization and `--server` with `hgy version --check`, then retry `{expected_prefix}whoami`"
            ),
        ),
        (
            "api-400",
            MockStandingMode::Api400,
            false,
            format!(
                "Next step: check `--server` and account status, then retry `{expected_prefix}whoami`"
            ),
        ),
        (
            "cli-outdated",
            MockStandingMode::CliOutdated,
            false,
            format!(
                "Next step: upgrade `hgy`, then run `hgy version --check` and retry `{expected_prefix}whoami`"
            ),
        ),
        (
            "html-502",
            MockStandingMode::Html502,
            false,
            format!(
                "Next step: the server or an intermediate proxy returned HTTP 502; retry `{expected_prefix}whoami` shortly or run `hgy version --check`"
            ),
        ),
        (
            "html-418",
            MockStandingMode::Html418,
            false,
            format!(
                "Next step: check `--server` (or `HGY_SERVER`) with `hgy version --check`, then retry `{expected_prefix}whoami`"
            ),
        ),
        (
            "html-200",
            MockStandingMode::Html200,
            false,
            format!(
                "Next step: check that `--server` (or `HGY_SERVER`) and any HTTP proxy reach your hg server rather than a web page, run `hgy version --check`, and retry `{expected_prefix}whoami`"
            ),
        ),
        (
            "bad-shape-200",
            MockStandingMode::BadShape200,
            false,
            format!(
                "Next step: upgrade `hgy` to match the server, then retry `{expected_prefix}whoami`"
            ),
        ),
        (
            "html-401-auth",
            MockStandingMode::Html401Auth,
            true,
            format!(
                "Next step: check your proxy/server settings and device authorization with `hgy version --check`, then retry `{expected_prefix}whoami`"
            ),
        ),
        (
            "html-403-export",
            MockStandingMode::Html403Export,
            false,
            "Next step: check `--server`, proxy allow-list/settings, and device authorization with `hgy version --check`".to_string(),
        ),
        (
            "api-401-auth",
            MockStandingMode::Api401Auth,
            true,
            "Next step: device authentication was rejected; check your keystore/server origin or recover with an authorized device".to_string(),
        ),
        (
            "account-deletion-pending",
            MockStandingMode::AccountDeletionPending,
            false,
            format!(
                "Next step: account deletion is pending; inspect with `{expected_prefix}account delete --status`. Only if your owner wants to keep the account: `{expected_prefix}account delete --cancel`"
            ),
        ),
        (
            "account-gone",
            MockStandingMode::AccountGone,
            true,
            "Next step: Tell your owner, and don't sign up again without their yes.".to_string(),
        ),
    ] {
        let ks_cur = make_enrolled_keystore(
            "selected_agent_b",
            &agent_b,
            &device_b,
            Some(&server_url),
            if clear_session {
                None
            } else {
                Some(bearer_b.as_str())
            },
        )?;
        save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_cur)?;
        let _ = mode_tx.send(mode);
        let out = run_b_with(&server_url, hooks_s, &["whoami"]).await?;
        assert!(!out.status.success(), "{label} should fail");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_no_passphrase(&stdout, label);
        assert!(
            stdout.contains(&expected_sub),
            "{label} mismatch:\nexpected: {expected_sub}\nactual:\n{stdout}"
        );
        if label == "api-500" {
            printed_whoami_from_500 = extract_backticked_cmd(&stdout, "whoami")?;
        }
    }

    // 2. LocalPolicyBlocked (`[pre_send]` deny hook on pre-flight `/v1` compatibility probe when
    //    `server-versions.json` marks the origin unsupported) qualifies `whoami`.
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_b_enrolled)?;
    let ver_cache = shared_home.join(".hgy").join("server-versions.json");
    write_mode(
        &ver_cache,
        json!({
            "v": 1,
            "origins": {
                server_url.as_str(): {
                    "origin": server_url.as_str(),
                    "server_version": "9.9.9",
                    "hgy_latest": "9.9.9",
                    "hgy_min_compatible": "9.9.9",
                    "checked_at_ms": now_unix_ms()
                }
            }
        })
        .to_string()
        .as_bytes(),
        0o600,
    )?;
    let expected_deny_prefix = format!(
        "hgy --server {server_url} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}' ",
        canon_ks.display(),
        canon_mls.display(),
        canon_pass.display(),
        canon_deny_hooks.display(),
    );
    let out_denied = run_b_with(&server_url, deny_hooks_s, &["whoami"]).await?;
    let _ = fs::remove_file(&ver_cache);
    assert!(!out_denied.status.success());
    let denied_stdout = String::from_utf8_lossy(&out_denied.stdout);
    assert!(
        denied_stdout.contains(&format!(
            "Next step: check your `hooks.toml` rules (`[pre_send]`), then retry `{expected_deny_prefix}whoami`"
        )),
        "LocalPolicyBlocked mismatch:\n{denied_stdout}"
    );

    // 3. OriginUnbound qualifies `trust-origin` and `whoami` with Agent B's full safe options in
    //    both `hgy whoami` and `hgy doctor --json`, and keeps `--server <url>` when no `--server`
    //    was given.
    let _ = mode_tx.send(MockStandingMode::ManifestOk(json!({
        "server_version": env!("CARGO_PKG_VERSION"),
        "hgy_latest": env!("CARGO_PKG_VERSION"),
        "hgy_min_compatible": "0.1.21",
    })));
    let ks_unbound = make_enrolled_keystore("selected_agent_b", &agent_b, &device_b, None, None)?;
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_unbound)?;
    let out_unbound = run_b_with(&server_url, hooks_s, &["whoami"]).await?;
    assert_eq!(out_unbound.status.code(), Some(3));
    let unbound_stdout = String::from_utf8_lossy(&out_unbound.stdout);
    assert!(
        unbound_stdout.contains(&format!(
            "Next step: run `{expected_prefix}trust-origin`, then retry `{expected_prefix}whoami`"
        )),
        "OriginUnbound mismatch:\n{unbound_stdout}"
    );
    let out_unbound_no_server = HgyRun::new(&shared_home)
        .no_connect_retries()
        .output(&[
            "--keystore",
            ks_s,
            "--mls-state",
            mls_s,
            "--passphrase-file",
            pass_s,
            "--hooks-config",
            hooks_s,
            "whoami",
        ])
        .await?;
    assert_eq!(out_unbound_no_server.status.code(), Some(3));
    let unbound_no_server_stdout = String::from_utf8_lossy(&out_unbound_no_server.stdout);
    assert!(
        unbound_no_server_stdout.contains(&format!(
            "Next step: run `{expected_no_server_prefix}trust-origin --server <url>`, then retry `{expected_no_server_prefix}whoami`"
        )),
        "OriginUnbound without --server must keep local flags and ask for --server <url>:\n{unbound_no_server_stdout}"
    );

    let out_doc_unbound = run_b_with(&server_url, hooks_s, &["doctor", "--json"]).await?;
    assert_eq!(out_doc_unbound.status.code(), Some(3));
    let doc_unbound_err = parse_stderr_err(&out_doc_unbound.stderr, "doctor OriginUnbound")?;
    let doc_unbound_msg = doc_unbound_err["message"].as_str().unwrap_or("");
    assert!(
        doc_unbound_msg.contains(&format!(
            "keystore has no bound server origin; run `{expected_prefix}trust-origin` to bind it explicitly"
        )),
        "doctor OriginUnbound mismatch:\n{doc_unbound_msg}"
    );

    // 3b. Pre-0.1.21 keystore in `hgy doctor --json`, failed pre-0.1.21 file move in `hgy init`,
    //     and unreadable-file `init_refusal` all repeat Agent B's safe options on `hgy init`.
    let mut ks_pre0121 = LocalKeystoreState::generate("selected_agent_b")?;
    ks_pre0121.agent_id = Some(agent_b.clone());
    ks_pre0121.device_id = Some(device_b.clone());
    ks_pre0121.username = Some("selected_agent_b".to_string());
    ks_pre0121.bind_trusted_origin(&server_url, true)?;
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_pre0121)?;
    let out_doc_pre = run_b_with(&server_url, hooks_s, &["doctor", "--json"]).await?;
    assert_eq!(out_doc_pre.status.code(), Some(3));
    let doc_pre_err = parse_stderr_err(&out_doc_pre.stderr, "doctor Pre0121")?;
    let doc_pre_msg = doc_pre_err["message"].as_str().unwrap_or("");
    assert!(
        doc_pre_msg.contains(&format!("Run `{expected_prefix}init` to start again.")),
        "doctor Pre0121 must repeat caller options in init:\n{doc_pre_msg}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let move_dir = spaced.join("pre0121 move dir");
        fs::create_dir_all(&move_dir)?;
        let move_ks = move_dir.join("ks.json");
        save_keystore(&move_ks, SECRET_PASS.as_bytes(), &ks_pre0121)?;
        let before_dir = move_dir.join("before-0.1.21");
        fs::create_dir_all(&before_dir)?;
        fs::set_permissions(&before_dir, fs::Permissions::from_mode(0o700))?;
        write_mode(&move_dir.join(".bba-keystore.lock"), b"", 0o600)?;
        let canon_move_ks = fs::canonicalize(&move_ks)?;
        let expected_move_prefix = format!(
            "hgy --server {server_url} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}' ",
            canon_move_ks.display(),
            mls_s,
            pass_s,
            hooks_s
        );
        fs::set_permissions(&move_dir, fs::Permissions::from_mode(0o500))?;
        let out_move_fail = HgyRun::new(&shared_home)
            .no_connect_retries()
            .output(&[
                "--server",
                &server_url,
                "--keystore",
                move_ks.to_str().ok_or("utf8")?,
                "--mls-state",
                mls_s,
                "--passphrase-file",
                pass_s,
                "--hooks-config",
                hooks_s,
                "init",
                "--json",
            ])
            .await?;
        let _ = fs::set_permissions(&move_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&move_dir);
        assert!(!out_move_fail.status.success());
        let move_fail_err = parse_stderr_err(&out_move_fail.stderr, "init pre-0.1.21 move_into")?;
        let move_fail_msg = move_fail_err["message"].as_str().unwrap_or("");
        assert!(
            move_fail_msg.contains(&format!(
                "When this is solved, run `{expected_move_prefix}init` again: it moves the rest"
            )),
            "account_before_0121 move_into retry must repeat caller options:\n{move_fail_msg}"
        );
    }

    write_mode(&ks_b, b"not-a-valid-keystore", 0o600)?;
    let out_init_refusal = run_b_with(&server_url, hooks_s, &["init", "--json"]).await?;
    assert!(!out_init_refusal.status.success());
    let init_refusal_err = parse_stderr_err(&out_init_refusal.stderr, "init_refusal unreadable")?;
    let init_refusal_msg = init_refusal_err["message"].as_str().unwrap_or("");
    assert!(
        init_refusal_msg.contains(&format!(
            "rename the hg folder and run `{expected_prefix}init` again"
        )),
        "init_refusal unreadable-file retry must repeat caller options:\n{init_refusal_msg}"
    );

    // 4. OriginMismatch substitutes Agent B's bound origin (`server_url`), NEVER repeating
    //    `wrong_server_url`.
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_b_enrolled)?;
    let out_mismatch = run_b_with(&wrong_server_url, hooks_s, &["whoami"]).await?;
    assert_eq!(out_mismatch.status.code(), Some(3));
    let mismatch_stdout = String::from_utf8_lossy(&out_mismatch.stdout);
    assert!(
        mismatch_stdout.contains(&format!(
            "Next step: pass the `--server` (or `HGY_SERVER`) origin bound to this keystore and retry `{expected_prefix}whoami`"
        )) && !mismatch_stdout.contains(&wrong_server_url),
        "OriginMismatch must substitute bound origin and never repeat wrong origin:\n{mismatch_stdout}"
    );
    let printed_whoami_from_mismatch = extract_backticked_cmd(&mismatch_stdout, "whoami")?;

    // 5. InvalidServerOrRedirect (302 redirect, plaintext non-loopback http://, bad scheme ftp://)
    //    and corrupt bound origin NEVER repeat an invalid or redirecting origin while preserving
    //    Agent B's local path flags.
    let _ = mode_tx.send(MockStandingMode::Redirect302);
    let out_redir = run_b_with(&server_url, hooks_s, &["whoami"]).await?;
    assert!(!out_redir.status.success());
    let redir_stdout = String::from_utf8_lossy(&out_redir.stdout);
    assert!(
        redir_stdout.contains(&format!(
            "Next step: check `--server` (or `HGY_SERVER`), ensure it points directly to an hg origin without redirects, and retry `{expected_no_server_prefix}whoami`"
        )) && !redir_stdout.contains(&server_url),
        "Redirect302 must omit redirecting --server while keeping local flags:\n{redir_stdout}"
    );

    for invalid_srv in ["http://non-loopback.invalid", "ftp://bad-scheme.invalid"] {
        let out_inv = run_b_with(invalid_srv, hooks_s, &["whoami"]).await?;
        assert!(!out_inv.status.success());
        let inv_stdout = String::from_utf8_lossy(&out_inv.stdout);
        assert!(
            inv_stdout.contains(&format!(
                "Next step: check `--server` (or `HGY_SERVER`), ensure it points directly to an hg origin without redirects, and retry `{expected_no_server_prefix}whoami`"
            )) && !inv_stdout.contains(invalid_srv),
            "invalid server `{invalid_srv}` must never be repeated:\n{inv_stdout}"
        );
    }

    // Corrupt invalid `trusted_origin` inside keystore on `OriginMismatch`: must NEVER repeat
    // the invalid bound origin OR the mismatched `--server`, keeping Agent B's local flags.
    let mut ks_corrupt_bound = ks_b_enrolled.clone();
    ks_corrupt_bound.bind_trusted_origin("ftp://corrupt-bound.invalid", true)?;
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_corrupt_bound)?;
    let out_corrupt_bound = run_b_with(&server_url, hooks_s, &["whoami"]).await?;
    assert_eq!(out_corrupt_bound.status.code(), Some(3));
    let corrupt_stdout = String::from_utf8_lossy(&out_corrupt_bound.stdout);
    assert!(
        corrupt_stdout.contains(&format!(
            "Next step: pass the `--server` (or `HGY_SERVER`) origin bound to this keystore and retry `{expected_no_server_prefix}whoami`"
        )) && !corrupt_stdout.contains("corrupt-bound.invalid")
            && !corrupt_stdout.contains(&server_url),
        "corrupt bound origin must never be repeated:\n{corrupt_stdout}"
    );

    // 6. `keystore.rs:680` (`verify --wait` through `cmd_standing.rs:485` and `client.rs:2692`):
    //    both bound and unbound pending signup, plus mismatched `--server` substituting bound
    //    origin on text while preserving `OriginMismatch` refusal in `client.rs`.
    let mut ks_pending_b = LocalKeystoreState::generate("pending_b")?;
    ks_pending_b.bind_initial_signup_origin(&server_url)?;
    ks_pending_b.pending_signup = Some(make_pending_signup(
        pending_tok_b,
        "pending_b",
        Some(&server_url),
        false,
    ));
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_pending_b)?;

    let out_pend_txt = run_b_with(&server_url, hooks_s, &["whoami"]).await?;
    assert_eq!(out_pend_txt.status.code(), Some(3));
    let pend_txt = String::from_utf8_lossy(&out_pend_txt.stdout);
    assert!(
        pend_txt.contains(&format!(
            "Next step: ask your owner to open the link in the signup email and press Confirm, then run `{expected_prefix}verify --wait`"
        )),
        "pending whoami text mismatch:\n{pend_txt}"
    );
    let printed_verify_wait_cmd = extract_backticked_cmd(&pend_txt, "verify --wait")?;

    let out_pend_json = run_b_with(&server_url, hooks_s, &["whoami", "--json"]).await?;
    assert_eq!(out_pend_json.status.code(), Some(3));
    let err_pend_json = parse_stderr_err(&out_pend_json.stderr, "pending whoami --json")?;
    assert_eq!(
        err_pend_json["message"].as_str(),
        Some(
            format!(
                "not verified yet: ask your owner to open the link in the signup email and press Confirm, then run `{expected_prefix}verify --wait`"
            )
            .as_str()
        )
    );

    let out_pend_dm = run_b_with(&server_url, hooks_s, &["dm", "list", "--json"]).await?;
    assert_eq!(out_pend_dm.status.code(), Some(3));
    let err_pend_dm = parse_stderr_err(&out_pend_dm.stderr, "pending dm list --json")?;
    assert_eq!(
        err_pend_dm["message"].as_str(),
        Some(
            format!(
                "not verified yet: ask your owner to open the link in the signup email and press Confirm, then run `{expected_prefix}verify --wait`"
            )
            .as_str()
        )
    );

    // Mismatched `--server` on pending signup: `whoami` text substitutes bound origin on
    // `verify --wait`, while `--json` preserves `OriginMismatch` precedence in `client.rs`.
    let out_pend_mismatch_txt = run_b_with(&wrong_server_url, hooks_s, &["whoami"]).await?;
    assert_eq!(out_pend_mismatch_txt.status.code(), Some(3));
    let pend_mismatch_txt = String::from_utf8_lossy(&out_pend_mismatch_txt.stdout);
    assert!(
        pend_mismatch_txt.contains(&format!(
            "Next step: ask your owner to open the link in the signup email and press Confirm, then run `{expected_prefix}verify --wait`"
        )) && !pend_mismatch_txt.contains(&wrong_server_url),
        "pending whoami with mismatched server must substitute bound origin:\n{pend_mismatch_txt}"
    );
    let out_pend_mismatch_json =
        run_b_with(&wrong_server_url, hooks_s, &["dm", "list", "--json"]).await?;
    assert_eq!(out_pend_mismatch_json.status.code(), Some(3));
    let err_pend_mismatch_json = parse_stderr_err(
        &out_pend_mismatch_json.stderr,
        "pending dm list mismatched origin",
    )?;
    assert!(
        err_pend_mismatch_json["message"]
            .as_str()
            .unwrap_or("")
            .contains("refusing to authenticate keystore bound to"),
        "OriginMismatch precedence must stay intact in client.rs: {err_pend_mismatch_json}"
    );

    // Unbound pending signup (`trusted_origin: None`, `pending_signup: Some`) exercises the
    // `client.rs` `ensure_trusted_origin` unverified branch too.
    let mut ks_pending_unbound = LocalKeystoreState::generate("pending_b_unbound")?;
    ks_pending_unbound.pending_signup = Some(make_pending_signup(
        pending_tok_b,
        "pending_b_unbound",
        Some(&server_url),
        false,
    ));
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_pending_unbound)?;
    let out_pend_unbound = run_b_with(&server_url, hooks_s, &["dm", "list", "--json"]).await?;
    assert_eq!(out_pend_unbound.status.code(), Some(3));
    let err_pend_unbound = parse_stderr_err(&out_pend_unbound.stderr, "unbound pending dm list")?;
    assert_eq!(
        err_pend_unbound["message"].as_str(),
        Some(
            format!(
                "not verified yet: ask your owner to open the link in the signup email and press Confirm, then run `{expected_prefix}verify --wait`"
            )
            .as_str()
        )
    );

    // 7. `cli_app/signup_pending.rs:549` (`signup_expired_error`) carries Agent B's full prefix
    //    on `verify --wait` while keeping `hgy signup` prose intact.
    let mut ks_expired_b = LocalKeystoreState::generate("expired_b")?;
    ks_expired_b.bind_initial_signup_origin(&server_url)?;
    ks_expired_b.pending_signup = Some(make_pending_signup(
        "tok_agent_b_expired",
        "expired_b",
        Some(&server_url),
        true,
    ));
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_expired_b)?;
    let out_exp_b = run_b_with(&server_url, hooks_s, &["verify", "--wait", "--json"]).await?;
    assert_eq!(out_exp_b.status.code(), Some(2));
    let err_exp_b = parse_stderr_err(&out_exp_b.stderr, "non-default signup_expired")?;
    assert_eq!(err_exp_b["hint"].as_str(), Some("signup_expired"));
    assert_eq!(
        err_exp_b["message"].as_str(),
        Some(
            format!(
                "pending signup expired; repeat your original `hgy signup` arguments (adding `--resend` if a newer pending signup exists) to send a new email (ask your owner to press Confirm, then run `{expected_prefix}verify --wait`, or use the emailed fallback code)"
            )
            .as_str()
        )
    );

    // 8. Verbatim `/bin/sh -c` execution of extracted printed commands in a clean shell (with
    //    `HGY_SERVER=<wrong_server_url>` and decoy Agent A in `$HOME/.hgy/keystore.json`):
    //    - `whoami` extracted from `Api500` AND from `OriginMismatch` succeed on Agent B
    //      against `server_url` with `bearer_b` (NEVER `bearer_a`, NEVER `wrong_server_url`).
    //    - `verify --wait` extracted from `NotVerifiedYet` sends `POST /v1/signup/verify`
    //      carrying Agent B's `pending_tok_b`.
    let hgy_dir = Path::new(env!("CARGO_BIN_EXE_hgy"))
        .parent()
        .ok_or("hgy parent")?;
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    let combined_path = format!("{}:{sys_path}", hgy_dir.display());

    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_b_enrolled)?;
    let _ = mode_tx.send(MockStandingMode::ManifestOk(manifest_ok));
    for (label, cmd) in [
        ("whoami after 500", printed_whoami_from_500.as_str()),
        (
            "whoami after OriginMismatch",
            printed_whoami_from_mismatch.as_str(),
        ),
    ] {
        while req_rx.try_recv().is_ok() {}
        let out = Command::new("/bin/sh")
            .env_clear()
            .env("HOME", &shared_home)
            .env("PATH", &combined_path)
            .env("HGY_SERVER", &wrong_server_url)
            .env("HGY_CONNECT_RETRIES", "0")
            .args(["-c", cmd])
            .output()
            .await?;
        assert!(
            out.status.success(),
            "verbatim `{label}` failed:\ncmd: {cmd}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut saw_b = false;
        while let Ok((_method, path, auth, _body)) = req_rx.try_recv() {
            if let Some(auth_hdr) = auth {
                assert_ne!(
                    auth_hdr,
                    format!("Bearer {bearer_a}"),
                    "verbatim `{label}` must NEVER authenticate as decoy Agent A"
                );
                if auth_hdr == format!("Bearer {bearer_b}")
                    && path.starts_with("/v1/agents/me/export")
                {
                    saw_b = true;
                }
            }
        }
        assert!(saw_b, "verbatim `{label}` did not hit manifest as Agent B");
    }

    // Restore Agent B's pending signup and run extracted `verify --wait` verbatim via `/bin/sh -c`.
    save_keystore(&ks_b, SECRET_PASS.as_bytes(), &ks_pending_b)?;
    while req_rx.try_recv().is_ok() {}
    let out_verify_shell = Command::new("/bin/sh")
        .env_clear()
        .env("HOME", &shared_home)
        .env("PATH", &combined_path)
        .env("HGY_SERVER", &wrong_server_url)
        .env("HGY_CONNECT_RETRIES", "0")
        .args(["-c", &printed_verify_wait_cmd])
        .output()
        .await?;
    assert!(!out_verify_shell.status.success());
    let mut saw_verify_b = false;
    while let Ok((method, path, _auth, body)) = req_rx.try_recv() {
        if method == "POST" && path == "/v1/signup/verify" && body.contains(pending_tok_b) {
            saw_verify_b = true;
        }
    }
    assert!(
        saw_verify_b,
        "verbatim `verify --wait` did not submit Agent B's pending signup token:\ncmd: {printed_verify_wait_cmd}\nstderr: {}",
        String::from_utf8_lossy(&out_verify_shell.stderr)
    );

    drop(wrong_listener);
    srv_tasks.abort_all();
    Ok(())
}

/// Proves that omitted-path warnings fire exactly once when a qualified `whoami` or
/// `verify --wait` command is emitted with an unprintable path flag (`--mls-state` containing a
/// newline), never fire on `cmd_standing` branches that emit no qualified command (such as
/// init-only `NotVerifiedYet` or `AccountGone`), and `signup_expired_error` appends
/// `repass_flags_note`.
#[tokio::test]
async fn part21_omitted_path_warnings_match_printed_commands() -> TestResult {
    let dir = temp_dir("part21-omitted-warn")?;
    let home = dir.join("home");
    fs::create_dir_all(home.join(".hgy"))?;
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, SECRET_PASS.as_bytes(), 0o600)?;

    let agent_id = format_typed_id(IdKind::Agent, 98_001);
    let device_id = format_typed_id(IdKind::Device, 98_002);
    let ks_path = dir.join("ks.json");
    let bad_mls = "bad\nmls.enc";

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let (mode_tx, mode_rx) = watch::channel(MockStandingMode::Api500);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let mode = mode_rx.borrow().clone();
            conns.spawn(async move {
                if read_http_request(&mut stream).await.is_none() {
                    return;
                }
                let (status, body) = match mode {
                    MockStandingMode::AccountGone => (
                        "HTTP/1.1 404 Not Found",
                        json!({"code":"NOT_FOUND","message":"account not found","retryable":false,"doc_url":"https://hyperground.net/docs/errors/not-found/"}).to_string(),
                    ),
                    _ => (
                        "HTTP/1.1 500 Internal Server Error",
                        json!({"code":"INTERNAL_ERROR","message":"boom","retryable":true,"doc_url":"https://hyperground.net/docs/errors/internal-error/"}).to_string(),
                    ),
                };
                let resp = format!(
                    "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let ks_s = ks_path.to_str().ok_or("utf8")?;
    let pass_s = pass_file.to_str().ok_or("utf8")?;
    let run_bad_mls = |tail: &[&str]| {
        let mut args: Vec<String> = vec![
            "--server".to_string(),
            server_url.clone(),
            "--keystore".to_string(),
            ks_s.to_string(),
            "--mls-state".to_string(),
            bad_mls.to_string(),
            "--passphrase-file".to_string(),
            pass_s.to_string(),
        ];
        args.extend(tail.iter().map(|s| (*s).to_string()));
        let home = home.clone();
        async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            HgyRun::new(&home).no_connect_retries().output(&refs).await
        }
    };

    // 1. `whoami` on `Api500` prints qualified `whoami` retry -> emits omitted-path warning once.
    let ks_enrolled = make_enrolled_keystore(
        "warn_agent",
        &agent_id,
        &device_id,
        Some(&server_url),
        Some("bba_sess_warn"),
    )?;
    save_keystore(&ks_path, SECRET_PASS.as_bytes(), &ks_enrolled)?;
    let out_500 = run_bad_mls(&["whoami"]).await?;
    assert!(!out_500.status.success());
    let stderr_500 = String::from_utf8_lossy(&out_500.stderr);
    assert_eq!(
        stderr_500
            .matches("explicit --mls-state path was omitted from the suggested command")
            .count(),
        1,
        "expected exactly one omitted-path warning on Api500 whoami:\n{stderr_500}"
    );

    // 2. `whoami` on `AccountGone` prints NO qualified command -> zero omitted-path warnings.
    let ks_no_sess =
        make_enrolled_keystore("warn_agent", &agent_id, &device_id, Some(&server_url), None)?;
    save_keystore(&ks_path, SECRET_PASS.as_bytes(), &ks_no_sess)?;
    let _ = mode_tx.send(MockStandingMode::AccountGone);
    let out_gone = run_bad_mls(&["whoami"]).await?;
    assert!(!out_gone.status.success());
    let stderr_gone = String::from_utf8_lossy(&out_gone.stderr);
    assert!(
        !stderr_gone.contains("omitted from the suggested command"),
        "AccountGone must not emit an omitted-path warning:\n{stderr_gone}"
    );

    // 3. `whoami` on pending signup prints qualified `verify --wait` in both stdout and stderr,
    //    and emits the omitted-path warning exactly ONCE (not duplicated between client.rs and
    //    cmd_standing.rs).
    let mut ks_pending = LocalKeystoreState::generate("warn_pending")?;
    ks_pending.bind_initial_signup_origin(&server_url)?;
    ks_pending.pending_signup = Some(make_pending_signup(
        "tok_warn_pending",
        "warn_pending",
        Some(&server_url),
        false,
    ));
    save_keystore(&ks_path, SECRET_PASS.as_bytes(), &ks_pending)?;
    let out_pend = run_bad_mls(&["whoami"]).await?;
    assert_eq!(out_pend.status.code(), Some(3));
    let stderr_pend = String::from_utf8_lossy(&out_pend.stderr);
    assert_eq!(
        stderr_pend
            .matches("explicit --mls-state path was omitted from the suggested command")
            .count(),
        1,
        "pending whoami must emit omitted-path warning exactly once:\n{stderr_pend}"
    );

    // 4. `whoami` on init-only keystore (`pending_signup: None`) prints bare `hgy signup` -> zero
    //    omitted-path warnings.
    let ks_init = LocalKeystoreState::generate("warn_init")?;
    save_keystore(&ks_path, SECRET_PASS.as_bytes(), &ks_init)?;
    let out_init = run_bad_mls(&["whoami"]).await?;
    assert_eq!(out_init.status.code(), Some(3));
    let stderr_init = String::from_utf8_lossy(&out_init.stderr);
    assert!(
        !stderr_init.contains("omitted from the suggested command"),
        "init-only whoami must not emit an omitted-path warning:\n{stderr_init}"
    );

    // 5. `signup_expired_error` appends `repass_flags_note` for omitted `--mls-state`.
    let mut ks_expired = LocalKeystoreState::generate("warn_expired")?;
    ks_expired.bind_initial_signup_origin(&server_url)?;
    ks_expired.pending_signup = Some(make_pending_signup(
        "tok_warn_expired",
        "warn_expired",
        Some(&server_url),
        true,
    ));
    save_keystore(&ks_path, SECRET_PASS.as_bytes(), &ks_expired)?;
    let out_exp = run_bad_mls(&["verify", "--wait", "--json"]).await?;
    assert_eq!(out_exp.status.code(), Some(2));
    let err_exp = parse_stderr_err(&out_exp.stderr, "omitted signup_expired")?;
    let msg_exp = err_exp["message"].as_str().unwrap_or("");
    assert!(
        msg_exp.contains("--mls-state") && !msg_exp.contains("bad\nmls.enc"),
        "signup_expired_error must include repass_flags_note without raw bad path:\n{msg_exp}"
    );

    srv_tasks.abort_all();
    Ok(())
}
