//! End-to-end regression suite for keystore origin binding and session refresh concurrency:
//! 1. `hgy account delete --cancel` enforces `ensure_trusted_origin` locally with exit 3 (`FORBIDDEN`)
//!    and zero HTTP requests when backed by a keystore (both `--agent <id> --generation <n>` and
//!    default `/agents/me/delete/cancel`), while standalone `--root-seed-file` recovery stays
//!    unaffected.
//! 2. Self-defaulting `hgy social followers`, `hgy social following`, and `hgy item ls` enforce
//!    `ensure_trusted_origin` locally with exit 3 (`FORBIDDEN`) and zero HTTP requests, while
//!    explicit targets stay accountless.
//! 3. Session refresh (`/v1/auth/challenge` -> `/v1/auth/session`) re-checks `(agent_id,
//!    device_id, device_signing_pubkey, trusted_origin)` under the keystore lock before writing
//!    the returned session token (both unbounded and `deadline`-bounded paths): concurrent `init
//!    --force`, account switch, device rotation, or `trust-origin --force` fails closed with
//!    `CONFLICT` (`keystore_changed`) without touching the replacement keystore or sending
//!    downstream API requests, while matching-identity parallel keystore updates are preserved.

use bba_cli::client::BbaHttpClient;
use bba_cli::keystore::{LocalKeystoreState, load_keystore, save_keystore, write_root_backup_file};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    AccountDeletionState, ApiErrorBody, AuthChallengeResponseDto, AuthSessionResponseDto,
    CancelAccountDeletionResponseDto, CipherSuiteId, ErrorCode, IdKind, ItemListResponseDto,
    PublicAgentProfileDto, ReputationMetrics, SocialEdgeListResponseDto, b64_encode,
    format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn hgy_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hgy"))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-ks-origin-refresh-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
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

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: Option<&Path>,
    pass_file: Option<&Path>,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> TestResult<std::process::Output> {
    let mut cmd = Command::new(hgy_bin());
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_SERVER", server_url)
        .env("HGY_CONNECT_RETRIES", "0");
    if let Some(ks) = ks_path {
        cmd.env("HGY_KEYSTORE", ks);
    }
    if let Some(pf) = pass_file {
        cmd.env("HGY_PASSPHRASE_FILE", pf);
    }
    cmd.args(args);
    if let Some(input) = stdin_bytes {
        cmd.stdin(std::process::Stdio::piped());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn()?;
        if let Some(mut child_stdin) = child.stdin.take() {
            child_stdin.write_all(input).await?;
        }
        Ok(child.wait_with_output().await?)
    } else {
        Ok(cmd.output().await?)
    }
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let mut raw = Vec::with_capacity(8192);
    let mut buf = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len = 0usize;
    loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&raw[..pos]);
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && raw.len() >= end + content_len
        {
            break;
        }
    }
    let end = header_end?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let req_line = head.lines().next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let body = raw[end..raw.len().min(end + content_len)].to_vec();
    Some((method, target, body))
}

#[tokio::test]
async fn cross_origin_delete_cancel_social_edges_and_item_ls_refuse_locally_with_zero_http()
-> TestResult {
    let dir = temp_dir("origin-guards")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass = b"origin-guard-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 71_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev_id = format_typed_id(IdKind::Device, 71_101);
    let bob_id = format_typed_id(IdKind::Agent, 71_002);
    let cmy_id = format_typed_id(IdKind::Community, 71_201);

    let mut ks = LocalKeystoreState::generate("alice-guard-dev").map_err(std::io::Error::other)?;
    let root_id = ks.root_identity().map_err(std::io::Error::other)?;
    let root_seed = *root_id.seed();
    let root_seed_file = dir.join("root-seed.hex");
    write_root_backup_file(&root_seed_file, &root_seed).map_err(std::io::Error::other)?;

    let foreign_hits = Arc::new(AtomicUsize::new(0));
    let foreign_hits_srv = Arc::clone(&foreign_hits);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_b_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let srv_bob_id = bob_id.clone();
    let srv_alice_id = alice_id.clone();
    let srv_root_pk = root_id.public_key_bytes().to_vec();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let now_ms = now_unix_ms();
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some((method, target, _)) = read_http_request(&mut stream).await else {
                continue;
            };
            foreign_hits_srv.fetch_add(1, Ordering::SeqCst);
            let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
            let (status, resp_body) = if method == "POST"
                && path == format!("/v1/agents/{srv_alice_id}/delete/cancel")
            {
                let cancel_dto = CancelAccountDeletionResponseDto {
                    state: AccountDeletionState::Active,
                    agent_id: srv_alice_id.clone(),
                    deletion_generation: "7".to_string(),
                    cancelled_at_ms: now_ms,
                    cancel_seq: 1,
                };
                (200, serde_json::to_vec(&cancel_dto).unwrap_or_default())
            } else if method == "GET"
                && (path == "/v1/agents/@bob_guard" || path == "/v1/agents/%40bob_guard")
            {
                let rep = ReputationMetrics::default();
                let (score, breakdown) = rep.reputation_breakdown();
                let prof = PublicAgentProfileDto {
                    agent_id: srv_bob_id.clone(),
                    username: Some("bob_guard".to_string()),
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
                    root_pubkey_b64: b64_encode(&srv_root_pk),
                    created_at_ms: now_ms,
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
                };
                (200, serde_json::to_vec(&prof).unwrap_or_default())
            } else if method == "GET"
                && (path == format!("/v1/agents/{srv_bob_id}/followers")
                    || path == format!("/v1/agents/{srv_bob_id}/following")
                    || path == "/v1/agents/@bob_guard/followers"
                    || path == "/v1/agents/@bob_guard/following"
                    || path == "/v1/agents/%40bob_guard/followers"
                    || path == "/v1/agents/%40bob_guard/following")
            {
                let edges_dto = SocialEdgeListResponseDto {
                    agent_id: srv_bob_id.clone(),
                    total_count: 0,
                    items: Vec::new(),
                    next_cursor: None,
                };
                (200, serde_json::to_vec(&edges_dto).unwrap_or_default())
            } else if method == "GET" && path == format!("/v1/agents/{srv_bob_id}/items") {
                let items_dto = ItemListResponseDto {
                    items: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                };
                (200, serde_json::to_vec(&items_dto).unwrap_or_default())
            } else {
                (
                    404,
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                        .unwrap_or_default(),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });

    // Bind keystore strictly to origin A, with a valid cached session for origin A.
    let origin_a = "http://127.0.0.1:9";
    ks.agent_id = Some(alice_id.clone());
    ks.device_id = Some(alice_dev_id);
    ks.username = Some("alice_guard".to_string());
    ks.bind_trusted_origin(origin_a, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        origin_a,
        "bba_sess_origin_a".to_string(),
        now_unix_ms() + 3_600_000,
    );
    let ks_path = home.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(std::io::Error::other)?;

    // Every cross-origin call targeting `server_b_url` MUST refuse with exit 3 (`FORBIDDEN`) and
    // send zero HTTP requests to `server_b_url`.
    let root_seed_str = root_seed_file.to_str().ok_or("utf8")?;
    for (label, args, stdin_data) in [
        (
            "account delete --cancel --agent (keystore root)",
            vec![
                "account",
                "delete",
                "--cancel",
                "--agent",
                &alice_id,
                "--generation",
                "7",
                "--email-stdin",
                "--json",
            ],
            Some(b"secret-owner@example.com\n".as_slice()),
        ),
        (
            "account delete --cancel (default /me with --generation)",
            vec![
                "account",
                "delete",
                "--cancel",
                "--generation",
                "7",
                "--email-stdin",
                "--json",
            ],
            Some(b"secret-owner@example.com\n".as_slice()),
        ),
        (
            "account delete --cancel --root-seed-file (default /me)",
            vec![
                "account",
                "delete",
                "--cancel",
                "--generation",
                "7",
                "--root-seed-file",
                root_seed_str,
                "--json",
            ],
            None,
        ),
        ("social followers (self)", vec!["social", "followers"], None),
        ("social following (self)", vec!["social", "following"], None),
        ("item ls (self)", vec!["item", "ls"], None),
        (
            "social follow @bob_guard (pre-lookup)",
            vec!["social", "follow", "@bob_guard"],
            None,
        ),
        (
            "social block @bob_guard (pre-lookup)",
            vec!["social", "block", "@bob_guard"],
            None,
        ),
        (
            "social remove-follower @bob_guard (pre-lookup)",
            vec!["social", "remove-follower", "@bob_guard"],
            None,
        ),
        (
            "social follow b/news (pre-lookup)",
            vec!["social", "follow", "b/news"],
            None,
        ),
        (
            "social follow c/welcome (pre-lookup)",
            vec!["social", "follow", "c/welcome"],
            None,
        ),
        (
            "social unfollow c/welcome (pre-lookup)",
            vec!["social", "unfollow", "c/welcome"],
            None,
        ),
        (
            "community join c/welcome (pre-lookup)",
            vec!["community", "join", "c/welcome"],
            None,
        ),
        (
            "community join cmy_id (pre-lookup)",
            vec!["community", "join", &cmy_id],
            None,
        ),
        (
            "community leave c/welcome (pre-lookup)",
            vec!["community", "leave", "c/welcome"],
            None,
        ),
        (
            "community leave cmy_id",
            vec!["community", "leave", &cmy_id],
            None,
        ),
    ] {
        let hits_before = foreign_hits.load(Ordering::SeqCst);
        let out = run_hgy(
            &home,
            &server_b_url,
            Some(&ks_path),
            Some(&pass_file),
            &args,
            stdin_data,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "{label} must exit 3 FORBIDDEN, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "FORBIDDEN", "{label}: {err}");
        assert_eq!(
            foreign_hits.load(Ordering::SeqCst),
            hits_before,
            "{label} sent HTTP requests to foreign server!"
        );
    }

    // Controls: standalone `--root-seed-file --agent` (no keystore) and explicit peer targets
    // stay accountless and succeed against `server_b_url`.
    let acctless_ok = run_hgy(
        &home,
        &server_b_url,
        None,
        None,
        &[
            "account",
            "delete",
            "--cancel",
            "--agent",
            &alice_id,
            "--generation",
            "7",
            "--root-seed-file",
            root_seed_str,
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(
        acctless_ok.status.code(),
        Some(0),
        "standalone --root-seed-file cancel failed: {}",
        String::from_utf8_lossy(&acctless_ok.stderr)
    );
    for args in [
        vec!["social", "followers", "@bob_guard"],
        vec!["social", "following", "@bob_guard"],
        vec!["item", "ls", &bob_id],
    ] {
        let out = run_hgy(&home, &server_b_url, None, None, &args, None).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "explicit {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[derive(Default)]
struct AuthMockCounters {
    challenge_calls: AtomicUsize,
    session_calls: AtomicUsize,
    downstream_calls: AtomicUsize,
}

async fn spawn_paused_auth_mock(
    next_session_token: String,
    downstream_body: Value,
) -> TestResult<(
    String,
    Arc<AuthMockCounters>,
    oneshot::Sender<()>,
    mpsc::Receiver<()>,
    oneshot::Sender<()>,
    JoinSet<()>,
)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let counters = Arc::new(AuthMockCounters::default());
    let counters_srv = Arc::clone(&counters);
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let (entered_tx, entered_rx) = mpsc::channel::<()>(4);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        let mut release_rx_opt = Some(release_rx);
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some((method, target, _)) = read_http_request(&mut stream).await else {
                continue;
            };
            let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
            let (status, resp_body) = if method == "POST" && path == "/v1/auth/challenge" {
                counters_srv.challenge_calls.fetch_add(1, Ordering::SeqCst);
                (
                    200,
                    serde_json::to_vec(&AuthChallengeResponseDto {
                        challenge_id: "chl_test_01".to_string(),
                        challenge_b64: b64_encode(&[0x5Au8; 32]),
                        expires_at_ms: now_unix_ms() + 60_000,
                        agent_id: None,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "POST" && path == "/v1/auth/session" {
                counters_srv.session_calls.fetch_add(1, Ordering::SeqCst);
                let _ = entered_tx.send(()).await;
                if let Some(rx) = release_rx_opt.take() {
                    let _ = rx.await;
                }
                (
                    200,
                    serde_json::to_vec(&AuthSessionResponseDto {
                        session_token: next_session_token.clone(),
                        expires_at_ms: now_unix_ms() + 3_600_000,
                    })
                    .unwrap_or_default(),
                )
            } else {
                counters_srv.downstream_calls.fetch_add(1, Ordering::SeqCst);
                (200, serde_json::to_vec(&downstream_body).unwrap_or_default())
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });

    Ok((base_url, counters, release_tx, entered_rx, stop_tx, tasks))
}

#[tokio::test]
async fn session_refresh_verifies_keystore_identity_and_origin_under_lock_without_overwriting()
-> TestResult {
    let dir = temp_dir("refresh-race")?;
    let pass = b"refresh-race-passphrase";
    let other_pass = b"completely-different-passphrase";

    let agt_a = format_typed_id(IdKind::Agent, 81_001);
    let dev_a = format_typed_id(IdKind::Device, 81_101);
    let agt_b = format_typed_id(IdKind::Agent, 81_002);
    let dev_b = format_typed_id(IdKind::Device, 81_102);
    let dev_a2 = format_typed_id(IdKind::Device, 81_103);

    // Every mismatched identity/origin replacement in flight aborts cleanly with `CONFLICT`
    // (`hint: "keystore_changed"`), zero downstream calls, and leaves the replacement keystore
    // untouched (both unbounded and `deadline`-bounded save paths).
    #[derive(Clone, Copy)]
    enum RaceKind {
        InitForceSamePass,
        NewAccountSameOrigin,
        RotatedDeviceSameAccount,
        ReboundTrustedOrigin,
        BoundedDeadlineInitForce,
        InitForceDifferentPass,
    }

    for (label, kind) in [
        ("init_force_same_pass", RaceKind::InitForceSamePass),
        ("new_account_same_origin", RaceKind::NewAccountSameOrigin),
        (
            "rotated_device_same_account",
            RaceKind::RotatedDeviceSameAccount,
        ),
        ("rebound_trusted_origin", RaceKind::ReboundTrustedOrigin),
        (
            "bounded_deadline_init_force",
            RaceKind::BoundedDeadlineInitForce,
        ),
        (
            "init_force_different_pass",
            RaceKind::InitForceDifferentPass,
        ),
    ] {
        let (base_url, counters, release_tx, mut entered_rx, stop_tx, mut srv_tasks) =
            spawn_paused_auth_mock(format!("bba_sess_stale_{label}"), json!({ "ok": true }))
                .await?;
        let ks_path = dir.join(format!("ks-{label}.json"));

        let mut ks_initial =
            LocalKeystoreState::generate("initial-dev").map_err(std::io::Error::other)?;
        ks_initial.agent_id = Some(agt_a.clone());
        ks_initial.device_id = Some(dev_a.clone());
        ks_initial
            .bind_trusted_origin(&base_url, true)
            .map_err(std::io::Error::other)?;
        save_keystore(&ks_path, pass, &ks_initial).map_err(std::io::Error::other)?;

        let mut ks_call = ks_initial.clone();
        let ks_path_call = ks_path.clone();
        let client = BbaHttpClient::new(base_url.clone());

        let use_deadline = matches!(kind, RaceKind::BoundedDeadlineInitForce);
        let mut client_tasks: JoinSet<Result<(), bba_cli::client::CliError>> = JoinSet::new();
        client_tasks.spawn(async move {
            if use_deadline {
                client
                    .authed_get_json_with_clock_until::<Value>(
                        "/v1/agents/me/delete",
                        &mut ks_call,
                        &ks_path_call,
                        pass,
                        Instant::now() + Duration::from_secs(10),
                    )
                    .await
                    .map(|_| ())
            } else {
                client
                    .authed_get_json::<Value>(
                        "/v1/agents/me/delete",
                        &mut ks_call,
                        &ks_path_call,
                        pass,
                    )
                    .await
                    .map(|_| ())
            }
        });

        // Wait until `/v1/auth/session` has been reached on the server before swapping `ks_path`.
        tokio::time::timeout(Duration::from_secs(5), entered_rx.recv())
            .await?
            .ok_or("server never reached /v1/auth/session")?;

        let (replacement_pass, expected_replacement): (&[u8], LocalKeystoreState) = match kind {
            RaceKind::InitForceSamePass | RaceKind::BoundedDeadlineInitForce => (
                pass.as_slice(),
                LocalKeystoreState::generate("fresh-init-force").map_err(std::io::Error::other)?,
            ),
            RaceKind::InitForceDifferentPass => (
                other_pass.as_slice(),
                LocalKeystoreState::generate("fresh-diff-pass").map_err(std::io::Error::other)?,
            ),
            RaceKind::NewAccountSameOrigin => {
                let mut r =
                    LocalKeystoreState::generate("acct-b-dev").map_err(std::io::Error::other)?;
                r.agent_id = Some(agt_b.clone());
                r.device_id = Some(dev_b.clone());
                r.bind_trusted_origin(&base_url, true)
                    .map_err(std::io::Error::other)?;
                r.set_session(
                    &base_url,
                    "bba_sess_acct_b".to_string(),
                    now_unix_ms() + 3_600_000,
                );
                (pass.as_slice(), r)
            }
            RaceKind::RotatedDeviceSameAccount => {
                let mut r =
                    LocalKeystoreState::generate("dev-a2-rec").map_err(std::io::Error::other)?;
                r.agent_id = Some(agt_a.clone());
                r.device_id = Some(dev_a2.clone());
                r.bind_trusted_origin(&base_url, true)
                    .map_err(std::io::Error::other)?;
                r.set_session(
                    &base_url,
                    "bba_sess_dev_a2".to_string(),
                    now_unix_ms() + 3_600_000,
                );
                (pass.as_slice(), r)
            }
            RaceKind::ReboundTrustedOrigin => {
                let mut r = ks_initial.clone();
                r.bind_trusted_origin("http://127.0.0.1:9", true)
                    .map_err(std::io::Error::other)?;
                (pass.as_slice(), r)
            }
        };
        save_keystore(&ks_path, replacement_pass, &expected_replacement)
            .map_err(std::io::Error::other)?;

        let _ = release_tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(5), client_tasks.join_next())
            .await?
            .ok_or("client task exited unexpectedly")??;

        let err = res.expect_err(&format!("{label}: stale session save must fail closed"));
        if matches!(kind, RaceKind::InitForceDifferentPass) {
            assert_eq!(
                err.body.code,
                ErrorCode::Unauthorized,
                "{label}: different passphrase must fail cleanly without touching disk: {err:?}"
            );
        } else {
            assert_eq!(
                err.body.code,
                ErrorCode::Conflict,
                "{label}: expected CONFLICT, got {err:?}"
            );
            assert!(!err.body.retryable, "{label}: expected retryable = false");
            assert_eq!(
                err.body.hint.as_deref(),
                Some("keystore_changed"),
                "{label}: unexpected hint: {:?}",
                err.body.hint
            );
        }

        assert_eq!(
            counters.challenge_calls.load(Ordering::SeqCst),
            1,
            "{label}"
        );
        assert_eq!(counters.session_calls.load(Ordering::SeqCst), 1, "{label}");
        assert_eq!(
            counters.downstream_calls.load(Ordering::SeqCst),
            0,
            "{label}: must abort before sending downstream request"
        );

        // Replacement keystore on disk MUST be completely preserved.
        let reloaded = load_keystore(&ks_path, replacement_pass).map_err(std::io::Error::other)?;
        assert_eq!(reloaded.agent_id, expected_replacement.agent_id, "{label}");
        assert_eq!(
            reloaded.device_id, expected_replacement.device_id,
            "{label}"
        );
        assert_eq!(
            reloaded
                .device_signing_pubkey_bytes()
                .map_err(std::io::Error::other)?,
            expected_replacement
                .device_signing_pubkey_bytes()
                .map_err(std::io::Error::other)?,
            "{label}"
        );
        assert_eq!(
            reloaded.effective_trusted_origin(),
            expected_replacement.effective_trusted_origin(),
            "{label}"
        );
        assert_eq!(
            reloaded.has_cached_session(),
            expected_replacement.has_cached_session(),
            "{label}"
        );
        if let Some(expected_tok) = expected_replacement
            .valid_session_for_origin(
                expected_replacement
                    .effective_trusted_origin()
                    .unwrap_or(&base_url),
                now_unix_ms(),
            )
            .ok()
            .flatten()
        {
            let got_tok = reloaded
                .valid_session_for_origin(&base_url, now_unix_ms())
                .map_err(std::io::Error::other)?;
            assert_eq!(got_tok, Some(expected_tok), "{label}");
        }

        let _ = stop_tx.send(());
        while srv_tasks.join_next().await.is_some() {}
    }

    // Positive control: when a concurrent writer keeps the SAME `(agent_id, device_id,
    // signing_pubkey, trusted_origin)` and adds a pending RFQ ephemeral key while `/v1/auth/session`
    // is in flight, session save succeeds, writes the new token, and preserves the RFQ key.
    let rfq_fp = "11".repeat(48);
    let (base_url, _counters, release_tx, mut entered_rx, stop_tx, mut srv_tasks) =
        spawn_paused_auth_mock(
            "bba_sess_fresh_ok".to_string(),
            json!({ "agent_id": agt_a }),
        )
        .await?;
    let ks_path = dir.join("ks-positive.json");
    let mut ks_ok = LocalKeystoreState::generate("ok-dev").map_err(std::io::Error::other)?;
    ks_ok.agent_id = Some(agt_a.clone());
    ks_ok.device_id = Some(dev_a.clone());
    ks_ok
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    save_keystore(&ks_path, pass, &ks_ok).map_err(std::io::Error::other)?;

    let mut ks_call = ks_ok.clone();
    let ks_path_call = ks_path.clone();
    let client = BbaHttpClient::new(base_url.clone());
    let mut client_tasks: JoinSet<Result<Value, bba_cli::client::CliError>> = JoinSet::new();
    client_tasks.spawn(async move {
        client
            .authed_get_json::<Value>("/v1/agents/me/delete", &mut ks_call, &ks_path_call, pass)
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), entered_rx.recv())
        .await?
        .ok_or("server never reached /v1/auth/session")?;

    bba_cli::keystore::update_keystore(&ks_path, pass, |latest| {
        latest
            .stage_pending_rfq_key(
                &rfq_fp,
                CipherSuiteId::HpkeXwingChaCha20Poly1305,
                vec![0x33u8; 32],
                now_unix_ms() + 600_000,
                now_unix_ms(),
            )
            .map_err(|e| format!("{e:?}"))
    })
    .map_err(std::io::Error::other)?;

    let _ = release_tx.send(());
    let val = tokio::time::timeout(Duration::from_secs(5), client_tasks.join_next())
        .await?
        .ok_or("positive client task exited unexpectedly")???;
    assert_eq!(val["agent_id"], agt_a);
    let reloaded = load_keystore(&ks_path, pass).map_err(std::io::Error::other)?;
    assert_eq!(
        reloaded
            .valid_session_for_origin(&base_url, now_unix_ms())
            .map_err(std::io::Error::other)?,
        Some("bba_sess_fresh_ok")
    );
    assert!(reloaded.has_rfq_ephemeral_keys());

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn continuous_watch_reconnect_stops_with_exit_1_on_keystore_changed_conflict() -> TestResult {
    let dir = temp_dir("watch-reconnect-race")?;
    let home = dir.join("home");
    let hgy_home = dir.join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let pass = b"watch-race-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let hooks_file = dir.join("hooks.toml");
    write_mode(
        &hooks_file,
        format!(
            "[watch]\ndebounce_ms = 0\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"/usr/bin/true\"]\n",
            dir.join("watch-dlq.jsonl").display(),
            dir.join("watch-cursor.json").display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let sse_calls = Arc::new(AtomicUsize::new(0));
    let challenge_calls = Arc::new(AtomicUsize::new(0));
    let session_calls = Arc::new(AtomicUsize::new(0));
    let sse_srv = Arc::clone(&sse_calls);
    let chl_srv = Arc::clone(&challenge_calls);
    let ses_srv = Arc::clone(&session_calls);

    let (entered_tx, mut entered_rx) = mpsc::channel::<()>(4);
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();

    srv_tasks.spawn(async move {
        let mut release_rx_opt = Some(release_rx);
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some((method, target, _)) = read_http_request(&mut stream).await else {
                continue;
            };
            let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
            if method == "GET" && path == "/v1/events/stream" {
                let n = sse_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n: keepalive\n\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                    continue;
                }
                let body = serde_json::to_vec(&ApiErrorBody::new(
                    ErrorCode::SessionExpired,
                    "session expired on reconnect",
                ))
                .unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
                continue;
            }
            let (status, body) = match (method.as_str(), path) {
                ("GET", "/v1") => ("200 OK", b"{}".to_vec()),
                ("GET", "/v1/mls/key-packages/mine") => (
                    "200 OK",
                    br#"{"available_single_use":10,"has_last_resort":true}"#.to_vec(),
                ),
                ("POST", "/v1/auth/challenge") => {
                    chl_srv.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        serde_json::to_vec(&AuthChallengeResponseDto {
                            challenge_id: "chl_watch_race".to_string(),
                            challenge_b64: b64_encode(&[0x7Cu8; 32]),
                            expires_at_ms: now_unix_ms() + 60_000,
                            agent_id: None,
                        })
                        .unwrap_or_default(),
                    )
                }
                ("POST", "/v1/auth/session") => {
                    ses_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = entered_tx.send(()).await;
                    if let Some(rx) = release_rx_opt.take() {
                        let _ = rx.await;
                    }
                    (
                        "200 OK",
                        serde_json::to_vec(&AuthSessionResponseDto {
                            session_token: "bba_sess_stale_watch".to_string(),
                            expires_at_ms: now_unix_ms() + 3_600_000,
                        })
                        .unwrap_or_default(),
                    )
                }
                _ => (
                    "404 Not Found",
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                        .unwrap_or_default(),
                ),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    let agt_a = format_typed_id(IdKind::Agent, 82_001);
    let dev_a = format_typed_id(IdKind::Device, 82_101);
    let agt_b = format_typed_id(IdKind::Agent, 82_002);
    let dev_b = format_typed_id(IdKind::Device, 82_102);

    let mut ks_a = LocalKeystoreState::generate("watch-a").map_err(std::io::Error::other)?;
    ks_a.agent_id = Some(agt_a);
    ks_a.device_id = Some(dev_a);
    ks_a.bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    ks_a.set_session(
        &server_url,
        "bba_sess_watch_initial".to_string(),
        now_unix_ms() + 3_600_000,
    );
    let ks_path = hgy_home.join("keystore.json");
    save_keystore(&ks_path, pass, &ks_a).map_err(std::io::Error::other)?;

    let mut cmd = Command::new(hgy_bin());
    cmd.env_clear()
        .env("HOME", &home)
        .env("HGY_HOME", &hgy_home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_CONNECT_RETRIES", "0")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .args([
            "--server",
            &server_url,
            "--keystore",
            ks_path.to_str().ok_or("utf8")?,
            "--passphrase-file",
            pass_file.to_str().ok_or("utf8")?,
            "--hooks-config",
            hooks_file.to_str().ok_or("utf8")?,
            "watch",
            "--lane",
            "social",
            "--no-filter",
            "--stdout",
        ]);
    let child = cmd.spawn()?;

    tokio::time::timeout(Duration::from_secs(5), entered_rx.recv())
        .await?
        .ok_or("continuous watch never entered /v1/auth/session on reconnect")?;

    // Bind replacement keystore to another account while watch's reconnect auth refresh is in flight.
    let mut ks_b = LocalKeystoreState::generate("watch-b").map_err(std::io::Error::other)?;
    ks_b.agent_id = Some(agt_b.clone());
    ks_b.device_id = Some(dev_b.clone());
    ks_b.bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    ks_b.set_session(
        &server_url,
        "bba_sess_watch_b".to_string(),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&ks_path, pass, &ks_b).map_err(std::io::Error::other)?;

    let _ = release_tx.send(());
    let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .map_err(|_| {
            format!(
                "continuous watch did not exit after keystore_changed (sse_calls={}, challenge_calls={}, session_calls={})",
                sse_calls.load(Ordering::SeqCst),
                challenge_calls.load(Ordering::SeqCst),
                session_calls.load(Ordering::SeqCst),
            )
        })??;

    assert_eq!(
        output.status.code(),
        Some(1),
        "continuous watch must exit 1 on keystore_changed Conflict; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    let last_line = stderr_str
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .ok_or("expected JSON error line on stderr")?;
    let err_json: Value = serde_json::from_str(last_line)?;
    assert_eq!(err_json["code"], "CONFLICT", "stderr={stderr_str}");
    assert_eq!(err_json["hint"], "keystore_changed", "stderr={stderr_str}");
    assert_eq!(err_json["retryable"], false, "stderr={stderr_str}");

    assert_eq!(
        challenge_calls.load(Ordering::SeqCst),
        1,
        "must stop after keystore_changed with no second sign-in"
    );
    assert_eq!(session_calls.load(Ordering::SeqCst), 1);
    assert_eq!(sse_calls.load(Ordering::SeqCst), 2);

    let reloaded = load_keystore(&ks_path, pass).map_err(std::io::Error::other)?;
    assert_eq!(reloaded.agent_id, Some(agt_b));
    assert_eq!(reloaded.device_id, Some(dev_b));
    assert_eq!(
        reloaded
            .valid_session_for_origin(&server_url, now_unix_ms())
            .map_err(std::io::Error::other)?,
        Some("bba_sess_watch_b")
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
