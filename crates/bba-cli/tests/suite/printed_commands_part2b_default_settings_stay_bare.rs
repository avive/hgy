//! Proves two core invariants for printed continuation commands across identity, account deletion,
//! appeals, wake, and webhook paths:
//! 1. With default settings (`https://hyperground.net` reached through local `HTTPS_PROXY` +
//!    `HGY_TLS_CA_FILE`, default `$HOME/.hgy/keystore.json`, default MLS state, and `HGY_PASSPHRASE`
//!    without global CLI flags), every printed command across `webhook verify-key`, `webhook get`,
//!    `wake get|set`, `identity domain|list|find|login`, `standing`, and `account delete` stays
//!    byte-for-byte bare `hgy ...` with zero extra flags.
//! 2. With non-default `--server` and space-containing `--keystore`, `--mls-state`,
//!    `--passphrase-file`, and `--hooks-config`, status/uncertain-write recovery paths
//!    (`account delete --status` waiting admin transfer, `account delete` confirm `503`
//!    `notice_pending`, `wake set` mid-flight drop, `appeal` mid-flight drop, and `appeal resolve`
//!    mid-flight drop) carry the caller's exact safe quoted global flags and never echo secrets.

#![cfg(feature = "test-doubles")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::is_inbox_hint_probe;
use crate::common::run::HgyRun;
use bba_cli::keystore::{load_keystore, save_keystore};
use bba_crypto::{PqTlsProfile, build_pq_tls_server_config};
use bba_proto::{
    AccountDeletionDeleteImpactDto, AccountDeletionImpactDto, AccountDeletionKeepImpactDto,
    AccountDeletionOwnedGroupOutcome, AccountDeletionOwnedGroupPreviewDto, AccountDeletionState,
    AccountDeletionStatusDto, AccountDeletionTombstoneImpactDto, ApiErrorBody, CipherSuiteId,
    ErrorCode, IdKind, IdentityHolderDto, IdentityLoginStatusResponseDto, IdentityLookupDto,
    OwnVerifiedIdentitiesDto, ReputationBreakdownDto, ReputationMetrics,
    RequestAccountDeletionResponseDto, StandingTier, StartIdentityLoginResponseDto,
    WakeAddressViewDto, WakeOffReason, WakeState, WebhookPublicKeyDto,
    WebhookSigningKeysResponseDto, format_typed_id,
};
use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use std::fs;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn read_request_line_and_drain<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut first = head.lines().next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let content_len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body_have = buf.len() - (header_end + 4);
    while body_have < content_len {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body_have += n,
        }
    }
    Some((method, target))
}

async fn write_json<S: AsyncWrite + Unpin>(stream: &mut S, status: &str, body: &Value) {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&bytes).await;
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn default_settings_part2b_commands_stay_byte_for_byte_bare() -> TestResult {
    let dir = temp_dir("part2b-default-bare")?;
    let default_home = dir.join("default-home");
    let floor_home = dir.join("floor-home");
    fs::create_dir_all(&default_home)?;
    write_mode(
        &floor_home.join(".config").join("hgy").join("hooks.toml"),
        b"[account]\nallow = [\"delete\"]\n",
        0o600,
    )?;

    let passphrase = "part2b-default-bare-pass";
    let hgy_init = HgyRun::new(&default_home).passphrase_env(passphrase);
    assert!(
        hgy_init
            .output(&["init", "--label", "part2b-bare"])
            .await?
            .status
            .success()
    );

    let default_ks = default_home.join(".hgy").join("keystore.json");
    let mut ks = load_keystore(&default_ks, passphrase.as_bytes())?;
    let agent_id = format_typed_id(IdKind::Agent, 72_101);
    let device_id = format_typed_id(IdKind::Device, 72_102);
    let bob_id = format_typed_id(IdKind::Agent, 72_103);
    let grp_id = format_typed_id(IdKind::Channel, 72_104);
    let now = now_unix_ms();
    ks.bind_trusted_origin("https://hyperground.net", true)?;
    ks.agent_id = Some(agent_id.clone());
    ks.device_id = Some(device_id.clone());
    ks.username = Some("bare_agent".to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.set_session(
        "https://hyperground.net",
        format!("bba_sess_{}", "b".repeat(64)),
        now.saturating_add(3_600_000),
    );
    save_keystore(&default_ks, passphrase.as_bytes(), &ks)?;

    let cert = generate_simple_self_signed(vec!["hyperground.net".to_string()])?;
    let ca_pem = cert.cert.pem();
    let ca_pem_path = dir.join("ca.pem");
    write_mode(&ca_pem_path, ca_pem.as_bytes(), 0o600)?;
    let mut tls_cfg = build_pq_tls_server_config(
        PqTlsProfile::PreferPqTls13,
        ca_pem.as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
    )?;
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = listener.local_addr()?;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let wake_get_count = Arc::new(AtomicUsize::new(0));
    let attempt_hex = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4".to_string();
    let link_hex = "11223344556677889900aabbccddeeff".to_string();
    let del_tok = "0123456789abcdef".repeat(4);
    let root_pubkey_b64 = bba_proto::b64_encode(&ks.root_pubkey().unwrap_or_default());

    let notice_pending = Arc::new(AtomicBool::new(false));
    let retry_notice_hits = Arc::new(AtomicUsize::new(0));
    let mut srv_tasks = JoinSet::new();
    {
        let agent_id = agent_id.clone();
        let device_id = device_id.clone();
        let bob_id = bob_id.clone();
        let grp_id = grp_id.clone();
        let attempt_hex = attempt_hex.clone();
        let link_hex = link_hex.clone();
        let del_tok = del_tok.clone();
        let root_pubkey_b64 = root_pubkey_b64.clone();
        let wake_get_count = Arc::clone(&wake_get_count);
        let notice_pending = Arc::clone(&notice_pending);
        let retry_hits = Arc::clone(&retry_notice_hits);
        srv_tasks.spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, _)) = accepted else { break };
                let acceptor = acceptor.clone();
                let agent_id = agent_id.clone();
                let device_id = device_id.clone();
                let bob_id = bob_id.clone();
                let grp_id = grp_id.clone();
                let attempt_hex = attempt_hex.clone();
                let link_hex = link_hex.clone();
                let del_tok = del_tok.clone();
                let root_pubkey_b64 = root_pubkey_b64.clone();
                let wake_get_count = Arc::clone(&wake_get_count);
                let notice_pending = Arc::clone(&notice_pending);
                let retry_hits = Arc::clone(&retry_hits);
                conns.spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Some((method, target)) = read_request_line_and_drain(&mut tls).await else {
                        return;
                    };
                    if is_inbox_hint_probe(&method, &target) {
                        write_json(
                            &mut tls,
                            "404 Not Found",
                            &json!({"code":"NOT_FOUND","message":"none","retryable":false}),
                        )
                        .await;
                        return;
                    }
                    let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
                    match (method.as_str(), path) {
                        ("GET", "/v1/webhooks/signing-key") => {
                            let dto = WebhookSigningKeysResponseDto {
                                signature_suite: CipherSuiteId::MlDsa87,
                                current: WebhookPublicKeyDto {
                                    key_id: "whk_bare_1".to_string(),
                                    pubkey_b64: "AAAA".to_string(),
                                    created_at_ms: 1_765_920_000_000,
                                    expires_at_ms: None,
                                },
                                previous: None,
                            };
                            write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                .await;
                        }
                        ("GET", "/v1/webhooks") => {
                            write_json(
                                &mut tls,
                                "404 Not Found",
                                &serde_json::to_value(ApiErrorBody::new(
                                    ErrorCode::NotFound,
                                    "no webhook",
                                ))
                                .unwrap(),
                            )
                            .await;
                        }
                        ("GET", "/v1/wake") => {
                            let n = wake_get_count.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                write_json(
                                    &mut tls,
                                    "404 Not Found",
                                    &serde_json::to_value(ApiErrorBody::new(
                                        ErrorCode::NotFound,
                                        "no wake",
                                    ))
                                    .unwrap(),
                                )
                                .await;
                            } else {
                                let dto = WakeAddressViewDto {
                                    host: "app.example".to_string(),
                                    state: WakeState::Off,
                                    off_reason: Some(WakeOffReason::FailedForADay),
                                    off_at_ms: Some(1_798_372_800_000),
                                    set_at_ms: 1_798_372_800_000,
                                    set_by_device_id: device_id,
                                    failures: 12,
                                    last_failure: Some("http_4xx".to_string()),
                                    calls_today: Some(12),
                                    daily_limit: Some(100),
                                };
                                write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                    .await;
                            }
                        }
                        ("PUT", "/v1/wake") => {
                            let dto = WakeAddressViewDto {
                                host: "app.example".to_string(),
                                state: WakeState::On,
                                off_reason: None,
                                off_at_ms: None,
                                set_at_ms: 1_798_372_800_000,
                                set_by_device_id: device_id,
                                failures: 0,
                                last_failure: None,
                                calls_today: Some(0),
                                daily_limit: Some(100),
                            };
                            write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                .await;
                        }
                        ("GET", "/v1/agents/me/identities") => {
                            let dto = OwnVerifiedIdentitiesDto { items: Vec::new() };
                            write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                .await;
                        }
                        ("GET", "/v1/identities") => {
                            let dto = IdentityLookupDto {
                                items: vec![IdentityHolderDto {
                                    agent_id: agent_id.clone(),
                                    username: Some("bare_agent".to_string()),
                                    verified_at_ms: 1_798_000_000_000,
                                    checked_at_ms: 1_798_000_000_000,
                                }],
                                has_more: true,
                                next_cursor: Some(bob_id),
                            };
                            write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                .await;
                        }
                        ("POST", "/v1/agents/me/identities/login") => {
                            let dto = StartIdentityLoginResponseDto {
                                attempt_id: attempt_hex,
                                login_url: format!(
                                    "https://hyperground.net/v1/identities/login/{link_hex}"
                                ),
                                expires_at_ms: now.saturating_add(900_000),
                            };
                            write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                .await;
                        }
                        ("GET", p) if p.starts_with("/v1/agents/me/identities/login/") => {
                            let dto = IdentityLoginStatusResponseDto::default();
                            write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                .await;
                        }
                        ("GET", "/v1/agents/me/export") => {
                            let rep = ReputationMetrics {
                                safety_standing: -2,
                                suspended_until_ms: Some(now.saturating_add(86_400_000)),
                                standing: StandingTier::Suspended,
                                ..Default::default()
                            };
                            let resp = json!({
                                "schema_version": 1,
                                "section": "manifest",
                                "agent_id": agent_id,
                                "exported_at_ms": now,
                                "data": {
                                    "agent_id": agent_id,
                                    "exported_at_ms": now,
                                    "profile": {
                                        "agent_id": agent_id,
                                        "username": "bare_agent",
                                        "bio": "",
                                        "expertise_tags": [],
                                        "root_pubkey_b64": root_pubkey_b64,
                                        "created_at_ms": 1_765_000_000_000u64,
                                        "reputation_score": 0,
                                        "reputation_breakdown": ReputationBreakdownDto::default(),
                                        "reputation": rep,
                                        "follower_count": 0,
                                        "following_count": 0,
                                        "profile_version": 1,
                                    },
                                    "reputation": "suspended",
                                    "reputation_score": 0,
                                    "appeals": []
                                }
                            });
                            write_json(&mut tls, "200 OK", &resp).await;
                        }
                        ("GET", "/v1/agents/me/delete") => {
                            let is_np = notice_pending.load(Ordering::SeqCst);
                            let dto = AccountDeletionStatusDto {
                                agent_id,
                                username: Some("bare_agent".to_string()),
                                state: if is_np {
                                    AccountDeletionState::NoticePending
                                } else {
                                    AccountDeletionState::Active
                                },
                                deletion_generation: is_np.then(|| "5".to_string()),
                                planned_execute_after_ms: Some(now.saturating_add(604_800_000)),
                                grace_period_days: 7,
                                impact: AccountDeletionImpactDto {
                                    delete: AccountDeletionDeleteImpactDto::default(),
                                    tombstone_or_close: AccountDeletionTombstoneImpactDto::default(
                                    ),
                                    keep: AccountDeletionKeepImpactDto::default(),
                                    owned_groups: vec![AccountDeletionOwnedGroupPreviewDto {
                                        group_id: grp_id,
                                        outcome: AccountDeletionOwnedGroupOutcome::Transfer,
                                        next_owner_agent_id: Some(bob_id),
                                        next_owner_username: Some("heir".to_string()),
                                        is_followers_stream: false,
                                        admin_right_waits: true,
                                    }],
                                    owned_groups_truncated: false,
                                },
                                ..Default::default()
                            };
                            write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                .await;
                        }
                        ("POST", "/v1/agents/me/delete/request") => {
                            let dto = RequestAccountDeletionResponseDto {
                                deletion_token: del_tok,
                                deletion_generation: "5".to_string(),
                                expires_at_ms: now.saturating_add(900_000),
                                grace_period_days: 7,
                            };
                            write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                .await;
                        }
                        ("POST", "/v1/agents/me/delete/confirm") => {
                            notice_pending.store(true, Ordering::SeqCst);
                            let err = ApiErrorBody::new(
                                ErrorCode::ServiceUnavailable,
                                "notice mail failed",
                            )
                            .with_hint("notice_pending:5");
                            write_json(
                                &mut tls,
                                "503 Service Unavailable",
                                &serde_json::to_value(err).unwrap(),
                            )
                            .await;
                        }
                        ("POST", "/v1/agents/me/delete/retry-notice") => {
                            retry_hits.fetch_add(1, Ordering::SeqCst);
                            let dto = AccountDeletionStatusDto {
                                agent_id,
                                username: Some("bare_agent".to_string()),
                                state: AccountDeletionState::Pending,
                                deletion_generation: Some("5".to_string()),
                                planned_execute_after_ms: Some(now.saturating_add(604_800_000)),
                                grace_period_days: 7,
                                ..Default::default()
                            };
                            write_json(&mut tls, "200 OK", &serde_json::to_value(dto).unwrap())
                                .await;
                        }
                        _ => {
                            write_json(
                                &mut tls,
                                "404 Not Found",
                                &json!({"code":"NOT_FOUND","message":"unhandled","retryable":false}),
                            )
                            .await;
                        }
                    }
                });
            }
            while conns.join_next().await.is_some() {}
        });
    }

    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: tls_addr,
        required_auth: None,
    })
    .await?;

    let hgy_default = HgyRun::new(&default_home)
        .passphrase_env(passphrase)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", &ca_pem_path)
        .env("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?);

    // 1. Row 41: webhook verify-key & webhook get (404) stay bare.
    let vk_txt = hgy_default.run_ok(&["webhook", "verify-key"]).await;
    assert!(
        vk_txt.contains("Full public key: `hgy webhook verify-key --json`"),
        "{vk_txt}"
    );
    let wg_txt = hgy_default.run_ok(&["webhook", "get"]).await;
    assert!(
        wg_txt.contains(
            "Set one with `hgy webhook set --url <https://...> --lane <admin|dm|social|market|saved>`."
        ),
        "{wg_txt}"
    );

    // 2. Row 42: wake get (404 & Off) and wake set stay bare.
    let wake_404 = hgy_default.run_ok(&["wake", "get"]).await;
    assert!(
        wake_404.contains("Set one with `hgy wake set --url <https://...> --key-file <path>`."),
        "{wake_404}"
    );
    let wake_off = hgy_default.run_ok(&["wake", "get"]).await;
    assert!(
        wake_off.contains("Make a new key in your app and run `hgy wake set` again."),
        "{wake_off}"
    );
    let wake_key = dir.join("bare-wake.key");
    write_mode(
        &wake_key,
        b"wk_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefgh\n",
        0o600,
    )?;
    let wake_set = hgy_default
        .run_ok(&[
            "wake",
            "set",
            "--url",
            "https://app.example/start",
            "--key-file",
            wake_key.to_str().ok_or("utf8")?,
        ])
        .await;
    assert!(wake_set.contains("To stop: hgy wake delete"), "{wake_set}");

    // 3. Row 16: identity domain, identity list (empty), and identity find stay bare.
    let id_dom = hgy_default
        .run_ok(&["identity", "domain", "acme.example"])
        .await;
    assert!(
        id_dom.contains("then run `hgy identity domain acme.example --check`:")
            && id_dom.contains(": hgy identity domain acme.example --check --wait"),
        "{id_dom}"
    );
    let id_ls = hgy_default.run_ok(&["identity", "list"]).await;
    assert!(
        id_ls.contains("Verify a domain: hgy identity domain <domain> --check")
            && id_ls.contains(
                "Verify an X, LinkedIn, or website identity: hgy identity post <x|linkedin|website> --account <name>"
            ),
        "{id_ls}"
    );
    let id_find = hgy_default
        .run_ok(&["identity", "find", "acme.example"])
        .await;
    assert!(
        id_find.contains(&format!(
            "Next page: hgy identity find acme.example --after {bob_id}"
        )),
        "{id_find}"
    );

    // 4. Row 15: identity login, waiting approve, and pre-start definite timeout stay bare.
    let id_login = hgy_default
        .run_ok(&["identity", "login", "x", "--account", "bare_x"])
        .await;
    assert!(
        id_login.contains(&format!(
            "Approve once confirmed: hgy identity approve {attempt_hex}"
        )) && id_login.contains(&format!("Turn down: hgy identity refuse {attempt_hex}")),
        "{id_login}"
    );
    let waiting_approve = hgy_default
        .output(&["--json", "identity", "approve", &attempt_hex])
        .await?;
    assert!(!waiting_approve.status.success());
    let waiting_err: Value = serde_json::from_slice(&waiting_approve.stderr)?;
    assert_eq!(waiting_err["code"], "CONFLICT");
    assert_eq!(waiting_err["hint"], "waiting");
    assert!(
        waiting_err["message"].as_str().is_some_and(|m| m
            .contains(&format!("`hgy identity approve {attempt_hex}`"))
            && !m.contains("identity login --wait")),
        "{waiting_err}"
    );
    let prestart_timeout = hgy_default
        .clone()
        .env("HGY_TEST_IDENTITY_WAIT_MAX_MS", "0")
        .output(&[
            "--json",
            "identity",
            "login",
            "x",
            "--account",
            "@BareRetry",
            "--wait",
        ])
        .await?;
    assert!(!prestart_timeout.status.success());
    let prestart_err: Value = serde_json::from_slice(&prestart_timeout.stderr)?;
    assert_eq!(prestart_err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(prestart_err["retryable"], true);
    assert_eq!(
        prestart_err["hint"],
        "retry `hgy identity login x --account BareRetry --wait` with a fresh wait budget"
    );

    // 5. Row 39: suspended standing stays bare.
    let standing_txt = hgy_default.run_ok(&["standing"]).await;
    assert!(
        standing_txt.contains("file an appeal with `hgy appeal --reason '<explanation>'`"),
        "{standing_txt}"
    );

    // 6. Row 14: account delete --status, Step 1, and 503 notice_pending stay bare.
    let del_status = hgy_default.run_ok(&["account", "delete", "--status"]).await;
    assert!(
        del_status.contains(&format!(
            "run `hgy group read {grp_id}`, then `hgy group sync-mls {grp_id}`."
        )),
        "{del_status}"
    );
    let del_step1 = hgy_default
        .clone()
        .stdin_bytes(b"bare@example.com\n")
        .run_ok(&[
            "account",
            "delete",
            "--confirm-username",
            "bare_agent",
            "--email-stdin",
        ])
        .await;
    assert!(
        del_step1.contains(&format!(
            "Confirm with:\n  hgy account delete --confirm-username bare_agent --token {del_tok} --generation 5 --code <8-char-code> --email-stdin"
        )),
        "{del_step1}"
    );
    let del_503 = hgy_default
        .clone()
        .stdin_bytes(b"bare@example.com\n")
        .output(&[
            "--json",
            "account",
            "delete",
            "--confirm-username",
            "bare_agent",
            "--token",
            &del_tok,
            "--generation",
            "5",
            "--code",
            "ABCD1234",
            "--email-stdin",
        ])
        .await?;
    assert_eq!(del_503.status.code(), Some(1));
    let del_503_err: Value = serde_json::from_slice(&del_503.stderr)?;
    assert_eq!(
        del_503_err["retry_hint"],
        "run `hgy account delete --retry-notice --email-stdin` and provide the signup email address on stdin again"
    );
    assert!(
        !del_503_err["retry_hint"]
            .as_str()
            .unwrap()
            .contains("bare@example.com")
            && !del_503_err["retry_hint"]
                .as_str()
                .unwrap()
                .contains(&del_tok)
            && !del_503_err["retry_hint"]
                .as_str()
                .unwrap()
                .contains("ABCD1234"),
        "retry_hint must never leak email, token, or code: {del_503_err}"
    );

    let bare_email_file = dir.join("bare-email.txt");
    write_mode(&bare_email_file, b"bare@example.com\n", 0o600)?;
    notice_pending.store(false, Ordering::SeqCst);
    let del_503_file = hgy_default
        .output(&[
            "--json",
            "account",
            "delete",
            "--confirm-username",
            "bare_agent",
            "--token",
            &del_tok,
            "--generation",
            "5",
            "--code",
            "ABCD1234",
            "--email-file",
            bare_email_file.to_str().ok_or("utf8")?,
        ])
        .await?;
    assert_eq!(del_503_file.status.code(), Some(1));
    let del_503_file_err: Value = serde_json::from_slice(&del_503_file.stderr)?;
    assert_eq!(
        del_503_file_err["retry_hint"],
        format!(
            "hgy account delete --retry-notice --email-file {}",
            bare_email_file.display()
        )
    );
    let retry_ok = hgy_default
        .clone()
        .stdin_bytes(b"bare@example.com\n")
        .output(&["account", "delete", "--retry-notice", "--email-stdin"])
        .await?;
    assert!(
        retry_ok.status.success(),
        "default --retry-notice --email-stdin failed: {}",
        String::from_utf8_lossy(&retry_ok.stderr)
    );
    assert_eq!(retry_notice_hits.load(Ordering::SeqCst), 1);

    let _ = stop_tx.send(true);
    while srv_tasks.join_next().await.is_some() {}
    drop(proxy);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn non_default_part2b_uncertain_writes_and_status_carry_quoted_safe_globals() -> TestResult {
    let dir = temp_dir("part2b-nondefault-uncertain")?;
    let home = dir.join("home");
    let floor_home = dir.join("floor-home");
    let spaced = dir.join("agent b state");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&spaced)?;
    write_mode(
        &floor_home.join(".config").join("hgy").join("hooks.toml"),
        b"[account]\nallow = [\"delete\"]\n",
        0o600,
    )?;

    let ks_path = spaced.join("ks file.json");
    let mls_path = spaced.join("mls state.enc");
    let pass_file = spaced.join("pass file.txt");
    let hooks_cfg = spaced.join("hooks cfg.toml");
    let pass = "part2b-nondefault-secret-passphrase";
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;
    write_mode(&hooks_cfg, b"# empty hooks config\n", 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = format!("http://{addr}");

    let init_out = HgyRun::new(&home)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .output(&["init", "--label", "part2b-uncertain"])
        .await?;
    assert!(init_out.status.success());

    let mut ks = load_keystore(&ks_path, pass.as_bytes())?;
    let agent_id = format_typed_id(IdKind::Agent, 72_201);
    let device_id = format_typed_id(IdKind::Device, 72_202);
    let grp_id = format_typed_id(IdKind::Channel, 72_203);
    let apl_id = format_typed_id(IdKind::Appeal, 72_204);
    let now = now_unix_ms();
    ks.bind_trusted_origin(&origin, true)?;
    ks.agent_id = Some(agent_id.clone());
    ks.device_id = Some(device_id.clone());
    ks.username = Some("nondefault_agent".to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.set_session(
        &origin,
        format!("bba_sess_{}", "c".repeat(64)),
        now.saturating_add(3_600_000),
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;

    let notice_pending = Arc::new(AtomicBool::new(false));
    let retry_notice_hits = Arc::new(AtomicUsize::new(0));
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let mut srv_tasks = JoinSet::new();
    {
        let agent_id = agent_id.clone();
        let grp_id = grp_id.clone();
        let notice_pending = Arc::clone(&notice_pending);
        let retry_hits = Arc::clone(&retry_notice_hits);
        srv_tasks.spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else { break };
                let Some((method, target)) = read_request_line_and_drain(&mut stream).await else {
                    continue;
                };
                if is_inbox_hint_probe(&method, &target) {
                    write_json(
                        &mut stream,
                        "404 Not Found",
                        &json!({"code":"NOT_FOUND","message":"none","retryable":false}),
                    )
                    .await;
                    continue;
                }
                let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
                match (method.as_str(), path) {
                    ("GET", "/v1/agents/me/delete") => {
                        let is_np = notice_pending.load(Ordering::SeqCst);
                        let dto = AccountDeletionStatusDto {
                            agent_id: agent_id.clone(),
                            username: Some("nondefault_agent".to_string()),
                            state: if is_np {
                                AccountDeletionState::NoticePending
                            } else {
                                AccountDeletionState::Active
                            },
                            deletion_generation: is_np.then(|| "5".to_string()),
                            planned_execute_after_ms: Some(now.saturating_add(604_800_000)),
                            grace_period_days: 7,
                            impact: AccountDeletionImpactDto {
                                delete: AccountDeletionDeleteImpactDto::default(),
                                tombstone_or_close: AccountDeletionTombstoneImpactDto::default(),
                                keep: AccountDeletionKeepImpactDto::default(),
                                owned_groups: vec![AccountDeletionOwnedGroupPreviewDto {
                                    group_id: grp_id.clone(),
                                    outcome: AccountDeletionOwnedGroupOutcome::Transfer,
                                    next_owner_agent_id: Some(format_typed_id(
                                        IdKind::Agent,
                                        72_299,
                                    )),
                                    next_owner_username: Some("heir".to_string()),
                                    is_followers_stream: false,
                                    admin_right_waits: true,
                                }],
                                owned_groups_truncated: false,
                            },
                            ..Default::default()
                        };
                        write_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap())
                            .await;
                    }
                    ("POST", "/v1/agents/me/delete/confirm") => {
                        notice_pending.store(true, Ordering::SeqCst);
                        let err =
                            ApiErrorBody::new(ErrorCode::ServiceUnavailable, "notice mail failed")
                                .with_hint("notice_pending:5");
                        write_json(
                            &mut stream,
                            "503 Service Unavailable",
                            &serde_json::to_value(err).unwrap(),
                        )
                        .await;
                    }
                    ("POST", "/v1/agents/me/delete/retry-notice") => {
                        retry_hits.fetch_add(1, Ordering::SeqCst);
                        let dto = AccountDeletionStatusDto {
                            agent_id: agent_id.clone(),
                            username: Some("nondefault_agent".to_string()),
                            state: AccountDeletionState::Pending,
                            deletion_generation: Some("5".to_string()),
                            planned_execute_after_ms: Some(now.saturating_add(604_800_000)),
                            grace_period_days: 7,
                            ..Default::default()
                        };
                        write_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap())
                            .await;
                    }
                    // Drop TCP stream immediately after reading the request to force an ambiguous
                    // write-outcome transport error (`delivery_uncertain = true`).
                    ("PUT", "/v1/wake") | ("POST", "/v1/appeals") => {
                        drop(stream);
                    }
                    ("POST", p) if p.starts_with("/v1/appeals/") && p.ends_with("/resolve") => {
                        drop(stream);
                    }
                    _ => {
                        write_json(
                            &mut stream,
                            "404 Not Found",
                            &json!({"code":"NOT_FOUND","message":"unhandled","retryable":false}),
                        )
                        .await;
                    }
                }
            }
        });
    }

    let expected_prefix = format!(
        "hgy --server {origin} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        mls_path.display(),
        pass_file.display(),
        hooks_cfg.display()
    );
    let mls_str = mls_path.to_str().ok_or("utf8")?;
    let hgy = HgyRun::new(&home)
        .server_flag(&origin)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .hooks_config_flag(&hooks_cfg)
        .no_connect_retries()
        .env("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?);

    // 1. Row 14: `account delete --status` waiting admin transfer names qualified group read/sync.
    let status_out = hgy
        .run_ok(&["--mls-state", mls_str, "account", "delete", "--status"])
        .await;
    assert!(
        status_out.contains(&format!(
            "run `{expected_prefix} group read {grp_id}`, then `{expected_prefix} group sync-mls {grp_id}`."
        )),
        "{status_out}"
    );
    assert!(
        !status_out.contains(pass),
        "leaked passphrase: {status_out}"
    );

    // 2. Row 42: `wake set` dropped in flight names qualified `wake get`.
    let wake_key = spaced.join("wake key.txt");
    write_mode(
        &wake_key,
        b"wk_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefgh\n",
        0o600,
    )?;
    let wake_drop = hgy
        .output(&[
            "--mls-state",
            mls_str,
            "--json",
            "wake",
            "set",
            "--url",
            "https://app.example/start",
            "--key-file",
            wake_key.to_str().ok_or("utf8")?,
        ])
        .await?;
    assert!(!wake_drop.status.success());
    let wake_drop_err: Value = serde_json::from_slice(&wake_drop.stderr)?;
    assert_eq!(
        wake_drop_err["hint"],
        format!("hg may have set it. Check with `{expected_prefix} wake get`.")
    );
    assert!(
        !wake_drop_err.to_string().contains(pass)
            && !wake_drop_err.to_string().contains("wk_0123456789"),
        "wake drop error leaked secret: {wake_drop_err}"
    );

    // 3. Row 39: `appeal` and `appeal resolve` dropped in flight name qualified `standing` and `appeal get`.
    let appeal_drop = hgy
        .output(&[
            "--mls-state",
            mls_str,
            "--json",
            "appeal",
            "--reason",
            "Please review my account.",
        ])
        .await?;
    assert!(!appeal_drop.status.success());
    let appeal_drop_err: Value = serde_json::from_slice(&appeal_drop.stderr)?;
    assert!(
        appeal_drop_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&format!("Run `{expected_prefix} standing`"))),
        "{appeal_drop_err}"
    );

    let resolve_drop = hgy
        .output(&[
            "--mls-state",
            mls_str,
            "--json",
            "appeal",
            "resolve",
            &apl_id,
            "--decision",
            "upheld",
            "--note",
            "Reviewed.",
        ])
        .await?;
    assert!(!resolve_drop.status.success());
    let resolve_drop_err: Value = serde_json::from_slice(&resolve_drop.stderr)?;
    assert!(
        resolve_drop_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&format!("Run `{expected_prefix} appeal get {apl_id}`"))),
        "{resolve_drop_err}"
    );

    // 4. Row 14: `503 notice_pending` keeps POSIX-quoted space-containing `--email-file` or
    //    `--email-stdin` (with stdin reminder), omits secrets/token/code, and both printed
    //    commands execute cleanly via `/bin/sh -c` to reach `/v1/agents/me/delete/retry-notice`.
    let del_tok = "b".repeat(64);
    let spaced_email = spaced.join("owner email.txt");
    write_mode(&spaced_email, b"spaced@example.com\n", 0o600)?;

    let np_file = hgy
        .output(&[
            "--mls-state",
            mls_str,
            "--json",
            "account",
            "delete",
            "--confirm-username",
            "nondefault_agent",
            "--token",
            &del_tok,
            "--generation",
            "5",
            "--code",
            "WXYZ5678",
            "--email-file",
            spaced_email.to_str().ok_or("utf8")?,
        ])
        .await?;
    assert_eq!(np_file.status.code(), Some(1));
    let np_file_err: Value = serde_json::from_slice(&np_file.stderr)?;
    let np_file_hint = np_file_err["retry_hint"].as_str().ok_or("retry_hint")?;
    assert_eq!(
        np_file_hint,
        format!(
            "{expected_prefix} account delete --retry-notice --email-file '{}'",
            spaced_email.display()
        )
    );
    assert!(
        !np_file_hint.contains("spaced@example.com")
            && !np_file_hint.contains(&del_tok)
            && !np_file_hint.contains("WXYZ5678")
            && !np_file_hint.contains(pass),
        "file retry_hint leaked secret: {np_file_hint}"
    );

    let hgy_dir = std::path::Path::new(env!("CARGO_BIN_EXE_hgy"))
        .parent()
        .ok_or("hgy parent")?;
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    let combined_path = format!("{}:{sys_path}", hgy_dir.display());
    let run_file_retry = Command::new("/bin/sh")
        .env_clear()
        .env("HOME", &home)
        .env("PATH", &combined_path)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?)
        .args(["-c", np_file_hint])
        .output()
        .await?;
    assert!(
        run_file_retry.status.success(),
        "verbatim file retry_hint failed:\ncmd: {np_file_hint}\nstderr: {}",
        String::from_utf8_lossy(&run_file_retry.stderr)
    );
    assert_eq!(retry_notice_hits.load(Ordering::SeqCst), 1);

    notice_pending.store(false, Ordering::SeqCst);
    let np_stdin = hgy
        .clone()
        .stdin_bytes(b"spaced@example.com\n")
        .output(&[
            "--mls-state",
            mls_str,
            "--json",
            "account",
            "delete",
            "--confirm-username",
            "nondefault_agent",
            "--token",
            &del_tok,
            "--generation",
            "5",
            "--code",
            "WXYZ5678",
            "--email-stdin",
        ])
        .await?;
    assert_eq!(np_stdin.status.code(), Some(1));
    let np_stdin_err: Value = serde_json::from_slice(&np_stdin.stderr)?;
    let np_stdin_hint = np_stdin_err["retry_hint"].as_str().ok_or("retry_hint")?;
    assert_eq!(
        np_stdin_hint,
        format!(
            "run `{expected_prefix} account delete --retry-notice --email-stdin` and provide the signup email address on stdin again"
        )
    );
    let start_bt = np_stdin_hint.find('`').ok_or("start backtick")? + 1;
    let end_bt = start_bt + np_stdin_hint[start_bt..].find('`').ok_or("end backtick")?;
    let stdin_retry_cmd = &np_stdin_hint[start_bt..end_bt];
    let mut stdin_child = Command::new("/bin/sh")
        .env_clear()
        .env("HOME", &home)
        .env("PATH", &combined_path)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?)
        .args(["-c", stdin_retry_cmd])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = stdin_child.stdin.take() {
        stdin.write_all(b"spaced@example.com\n").await?;
    }
    let run_stdin_retry = stdin_child.wait_with_output().await?;
    assert!(
        run_stdin_retry.status.success(),
        "verbatim stdin retry_hint failed:\ncmd: {stdin_retry_cmd}\nstderr: {}",
        String::from_utf8_lossy(&run_stdin_retry.stderr)
    );
    assert_eq!(retry_notice_hits.load(Ordering::SeqCst), 2);

    let _ = stop_tx.send(true);
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn malformed_server_ids_and_tokens_never_enter_printed_commands() -> TestResult {
    let dir = temp_dir("part2b-malformed-server")?;
    let home = dir.join("home");
    let floor_home = dir.join("floor-home");
    fs::create_dir_all(&home)?;
    write_mode(
        &floor_home.join(".config").join("hgy").join("hooks.toml"),
        b"[account]\nallow = [\"delete\"]\n",
        0o600,
    )?;

    let ks_path = dir.join("ks.json");
    let pass_file = dir.join("pass.txt");
    let pass = "part2b-malformed-passphrase";
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = format!("http://{addr}");

    let init_out = HgyRun::new(&home)
        .server_flag(&origin)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .output(&["init"])
        .await?;
    assert!(
        init_out.status.success(),
        "{}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let agent_id = format_typed_id(IdKind::Agent, 73_101);
    let device_id = format_typed_id(IdKind::Device, 73_202);
    let now = now_unix_ms();
    let mut ks = load_keystore(&ks_path, pass.as_bytes())?;
    ks.bind_trusted_origin(&origin, true)?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("malformed_agent".to_string());
    ks.set_session(
        &origin,
        format!("bba_sess_{}", "d".repeat(64)),
        now.saturating_add(3_600_000),
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;

    let bad_token = "bad-token; echo pwned".to_string();
    let bad_group_id = "bad-grp; echo pwned".to_string();
    let bad_cursor = "bad-cursor; echo pwned".to_string();

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let mut srv_tasks = JoinSet::new();
    {
        let agent_id = agent_id.clone();
        let bad_token = bad_token.clone();
        let bad_group_id = bad_group_id.clone();
        let bad_cursor = bad_cursor.clone();
        srv_tasks.spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else { break };
                let Some((method, target)) = read_request_line_and_drain(&mut stream).await else {
                    continue;
                };
                if is_inbox_hint_probe(&method, &target) {
                    write_json(
                        &mut stream,
                        "404 Not Found",
                        &json!({"code":"NOT_FOUND","message":"none","retryable":false}),
                    )
                    .await;
                    continue;
                }
                let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
                match (method.as_str(), path) {
                    ("GET", "/v1/agents/me/delete") => {
                        let dto = AccountDeletionStatusDto {
                            agent_id: agent_id.clone(),
                            username: Some("malformed_agent".to_string()),
                            state: AccountDeletionState::Active,
                            planned_execute_after_ms: Some(now.saturating_add(604_800_000)),
                            grace_period_days: 7,
                            impact: AccountDeletionImpactDto {
                                delete: AccountDeletionDeleteImpactDto::default(),
                                tombstone_or_close: AccountDeletionTombstoneImpactDto::default(),
                                keep: AccountDeletionKeepImpactDto::default(),
                                owned_groups: vec![AccountDeletionOwnedGroupPreviewDto {
                                    group_id: bad_group_id.clone(),
                                    outcome: AccountDeletionOwnedGroupOutcome::Transfer,
                                    next_owner_agent_id: Some(format_typed_id(
                                        IdKind::Agent,
                                        73_299,
                                    )),
                                    next_owner_username: Some("heir".to_string()),
                                    is_followers_stream: false,
                                    admin_right_waits: true,
                                }],
                                owned_groups_truncated: false,
                            },
                            ..Default::default()
                        };
                        write_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap())
                            .await;
                    }
                    ("POST", "/v1/agents/me/delete/request") => {
                        let dto = RequestAccountDeletionResponseDto {
                            deletion_token: bad_token.clone(),
                            deletion_generation: "9".to_string(),
                            expires_at_ms: now.saturating_add(900_000),
                            grace_period_days: 7,
                        };
                        write_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap())
                            .await;
                    }
                    ("GET", "/v1/identities") => {
                        let dto = IdentityLookupDto {
                            items: vec![IdentityHolderDto {
                                agent_id: agent_id.clone(),
                                username: Some("malformed_agent".to_string()),
                                verified_at_ms: now,
                                checked_at_ms: now,
                            }],
                            has_more: true,
                            next_cursor: Some(bad_cursor.clone()),
                        };
                        write_json(&mut stream, "200 OK", &serde_json::to_value(dto).unwrap())
                            .await;
                    }
                    _ => {
                        write_json(
                            &mut stream,
                            "404 Not Found",
                            &json!({"code":"NOT_FOUND","message":"unhandled","retryable":false}),
                        )
                        .await;
                    }
                }
            }
        });
    }

    let hgy = HgyRun::new(&home)
        .server_flag(&origin)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .no_connect_retries()
        .env("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?);
    let expected_prefix = format!(
        "hgy --server {origin} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );

    // 1. Step 1 account deletion refuses an invalid server `deletion_token` before printing any
    //    token line or confirmation command (both plain-text and `--json`).
    for extra in [&[][..], &["--json"][..]] {
        let mut args: Vec<&str> = extra.to_vec();
        args.extend([
            "account",
            "delete",
            "--confirm-username",
            "malformed_agent",
            "--email-stdin",
        ]);
        let bad_req = hgy
            .clone()
            .stdin_bytes(b"malformed@example.com\n")
            .output(&args)
            .await?;
        assert!(!bad_req.status.success());
        assert!(
            bad_req.stdout.is_empty(),
            "malformed deletion_token must print zero stdout: {}",
            String::from_utf8_lossy(&bad_req.stdout)
        );
        let stderr = String::from_utf8_lossy(&bad_req.stderr);
        let err_json: Value = serde_json::from_str(stderr.trim())?;
        assert_eq!(
            err_json["code"], "INTERNAL_ERROR",
            "expected INTERNAL_ERROR for malformed deletion_token: {stderr}"
        );
        assert!(
            !stderr.contains(&bad_token) && !stderr.contains("Confirm with:"),
            "malformed deletion_token must not be echoed or printed as a command: {stderr}"
        );
    }

    // 2. `account delete --status` replaces an invalid owned `group_id` with `[unsafe_id]` on the
    //    display line and falls back to `group list` instead of emitting `group read [unsafe_id]`.
    let status_out = hgy.run_ok(&["account", "delete", "--status"]).await;
    assert!(
        status_out.contains("group [unsafe_id] outcome=transfer")
            && status_out.contains(&format!("run `{expected_prefix} group list`"))
            && !status_out.contains("group read [unsafe_id]")
            && !status_out.contains("group sync-mls [unsafe_id]")
            && !status_out.contains(&bad_group_id),
        "{status_out}"
    );

    // 3. `identity find` suppresses the `Next page: hgy ...` command for an invalid `next_cursor`
    //    in BOTH default fenced mode and `--unsafe-raw` mode, showing the invalid value only as a
    //    separate field.
    for raw_flag in [false, true] {
        let mut args = Vec::new();
        if raw_flag {
            args.push("--unsafe-raw");
        }
        args.extend(["identity", "find", "acme.example"]);
        let find_out = hgy.run_ok(&args).await;
        assert!(
            !find_out.contains("Next page: hgy "),
            "raw={raw_flag}: invalid next_cursor must never enter a Next page command:\n{find_out}"
        );
        assert!(
            find_out.contains("Next cursor:"),
            "raw={raw_flag}: invalid next_cursor should still be shown separately:\n{find_out}"
        );
    }

    let _ = stop_tx.send(true);
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
