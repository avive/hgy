//! Regression tests for Codex part-2 #5 on `hgy commitments terms --to`:
//! 1. With an enrolled interactive keystore (PTY prompt with no non-interactive passphrase flags,
//!    OS keychain fallback under `test-doubles`, or normal credentials including expired-session
//!    login refresh), `--to` resolves `/v1/dms` and enforces open DM `auto_delete_ttl_ms` bounds
//!    (e.g., 24 h cap refuses 48 h terms and accepts 24 h terms).
//! 2. Whenever enrolled DM bounds cannot be verified (missing non-interactive credentials, wrong
//!    passphrase, wrong `trusted_origin`, 8-page `/v1/dms` search exhaustion, `/v1/dms` HTTP error,
//!    or open DM missing `group_id`), `hgy commitments terms --to` refuses exit 2 with hint
//!    `commitment_dm_bounds_unknown` and prints zero terms on stdout.
//! 3. Pending DM requests, confirmed `NotFound`, unenrolled `init`-only keystores, and empty-home
//!    accountless callers preserve the 7-day (`168 h`) opening-request horizon unchanged.

use bba_cli::keystore::{LocalKeystoreState, load_keystore, save_keystore};
use bba_proto::{
    AuthChallengeResponseDto, AuthSessionResponseDto, DmListResponseDto, DmStatus, DmViewDto,
    IdKind, PublicAgentProfileDto, ReputationMetrics, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const FROM_WALLET: &str = "0x1111111111111111111111111111111111111111";
const BOB_WALLET: &str = "0x2222222222222222222222222222222222222222";
const COMMITMENT_DM_BOUNDS_UNKNOWN_HINT: &str = "commitment_dm_bounds_unknown";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-terms-bounds-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    fs::canonicalize(&dir)
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn seed_enrolled_keystore(
    ks_path: &Path,
    pass: &str,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    token: &str,
) -> TestResult {
    let mut ks = LocalKeystoreState::generate("terms-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    ks.username = Some("alice".to_string());
    ks.bind_trusted_origin(server_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        server_url,
        token.to_string(),
        now_ms().saturating_add(3_600_000),
    );
    save_keystore(ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
    Ok(())
}

fn mock_profile(agent_id: &str, username: &str, wallet: &str) -> PublicAgentProfileDto {
    let rep = ReputationMetrics::default();
    let (reputation_score, reputation_breakdown) = rep.reputation_breakdown();
    PublicAgentProfileDto {
        agent_id: agent_id.to_string(),
        username: Some(username.to_string()),
        display_name: Some(username.to_string()),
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
        payable_x402_address: Some(wallet.to_string()),
        root_pubkey_b64: b64_encode(&[7u8; 32]),
        created_at_ms: 1_765_000_000_000,
        reputation_score,
        reputation_breakdown,
        reputation: rep,
        dm_policy: None,
        follower_count: 0,
        following_count: 0,
        pinned_post_id: None,
        deal_ratings: None,
        responsiveness: None,
        profile_version: 0,
        administers: Vec::new(),
        administers_truncated: false,
        founding_badge: None,
        verified_identities: Vec::new(),
        operator_account: false,
        last_activity_at_ms: None,
    }
}

fn make_dm(
    dm_raw: u64,
    initiator: &str,
    recipient: &str,
    status: DmStatus,
    group_id: Option<String>,
    auto_delete_ttl_ms: Option<u64>,
) -> DmViewDto {
    DmViewDto {
        dm_id: format_typed_id(IdKind::Dm, dm_raw),
        initiator_agent_id: initiator.to_string(),
        recipient_agent_id: recipient.to_string(),
        status,
        group_id,
        paid_ask_cents: None,
        paid_ask_asset: None,
        accepted_pay_to: None,
        payment_deadline_ms: None,
        payment_tx_hash: None,
        refund_tx_hash: None,
        auto_delete_ttl_ms,
        cipher_suite: None,
        encapsulated_key_b64: None,
        ciphertext_b64: None,
        device_seals: Vec::new(),
        created_at_ms: 1_765_000_000_000,
        updated_at_ms: 1_765_000_000_000,
        expires_at_ms: 1_900_000_000_000,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
    }
}

#[derive(Clone)]
enum MockDmsMode {
    List(Vec<DmViewDto>),
    ExhaustEightPages,
    ServerUnavailable,
}

struct MockTermsServerState {
    bob_profile: PublicAgentProfileDto,
    dms_mode: watch::Sender<MockDmsMode>,
    dms_mode_rx: watch::Receiver<MockDmsMode>,
    expected_token: watch::Sender<Option<String>>,
    expected_token_rx: watch::Receiver<Option<String>>,
    refreshed_token: String,
    fail_first_with_expired_once: AtomicBool,
    dms_gets: AtomicUsize,
    login_challenges: AtomicUsize,
    login_sessions: AtomicUsize,
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<(String, String, Option<String>)>> {
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let bearer = head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.eq_ignore_ascii_case("authorization") {
            v.trim().strip_prefix("Bearer ").map(str::to_string)
        } else {
            None
        }
    });
    let total_len = header_end + 4 + content_length;
    while buf.len() < total_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    buf.drain(..total_len);
    let req_line = head.lines().next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    Ok(Some((method, path, bearer)))
}

async fn start_mock_terms_server(
    bob_profile: PublicAgentProfileDto,
    mode: MockDmsMode,
    refreshed_token: &str,
) -> TestResult<(String, Arc<MockTermsServerState>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let (dms_tx, dms_rx) = watch::channel(mode);
    let (tok_tx, tok_rx) = watch::channel(None);
    let st = Arc::new(MockTermsServerState {
        bob_profile,
        dms_mode: dms_tx,
        dms_mode_rx: dms_rx,
        expected_token: tok_tx,
        expected_token_rx: tok_rx,
        refreshed_token: refreshed_token.to_string(),
        fail_first_with_expired_once: AtomicBool::new(false),
        dms_gets: AtomicUsize::new(0),
        login_challenges: AtomicUsize::new(0),
        login_sessions: AtomicUsize::new(0),
    });
    let st_srv = Arc::clone(&st);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let st_conn = Arc::clone(&st_srv);
            conns.spawn(async move {
                let mut buf = Vec::new();
                while let Ok(Some((method, path, bearer))) =
                    read_http_request(&mut stream, &mut buf).await
                {
                    let (status, body): (&str, Vec<u8>) = if method == "GET"
                        && (path == "/v1/agents/%40bob"
                            || path == "/v1/agents/@bob"
                            || path == format!("/v1/agents/{}", st_conn.bob_profile.agent_id))
                    {
                        (
                            "200 OK",
                            serde_json::to_vec(&st_conn.bob_profile).unwrap_or_default(),
                        )
                    } else if method == "POST" && path == "/v1/auth/challenge" {
                        st_conn.login_challenges.fetch_add(1, Ordering::SeqCst);
                        let chal = AuthChallengeResponseDto {
                            challenge_id: "chl_refresh_test_01".to_string(),
                            challenge_b64: b64_encode(&[9u8; 32]),
                            expires_at_ms: now_ms().saturating_add(60_000),
                            agent_id: None,
                        };
                        ("200 OK", serde_json::to_vec(&chal).unwrap_or_default())
                    } else if method == "POST" && path == "/v1/auth/session" {
                        st_conn.login_sessions.fetch_add(1, Ordering::SeqCst);
                        let tok = st_conn.refreshed_token.clone();
                        st_conn.expected_token.send_replace(Some(tok.clone()));
                        let sess = AuthSessionResponseDto {
                            session_token: tok,
                            expires_at_ms: now_ms().saturating_add(3_600_000),
                        };
                        ("200 OK", serde_json::to_vec(&sess).unwrap_or_default())
                    } else if method == "GET" && path.starts_with("/v1/dms") {
                        let exp_opt = st_conn.expected_token_rx.borrow().clone();
                        if st_conn
                            .fail_first_with_expired_once
                            .swap(false, Ordering::SeqCst)
                            || exp_opt.as_deref().is_some_and(|t| bearer.as_deref() != Some(t))
                        {
                            let body = json!({
                                "code": "SESSION_EXPIRED",
                                "message": "session expired",
                                "retryable": true,
                            });
                            ("401 Unauthorized", serde_json::to_vec(&body).unwrap_or_default())
                        } else {
                            let call_idx = st_conn.dms_gets.fetch_add(1, Ordering::SeqCst);
                            let mode = st_conn.dms_mode_rx.borrow().clone();
                            match mode {
                                MockDmsMode::List(dms) => {
                                    let page = DmListResponseDto {
                                        dms,
                                        next_cursor: None,
                                    };
                                    ("200 OK", serde_json::to_vec(&page).unwrap_or_default())
                                }
                                MockDmsMode::ExhaustEightPages => {
                                    let page_base = 80_000u64.saturating_sub(call_idx as u64 * 100);
                                    let mut page_dms = Vec::with_capacity(100);
                                    for i in 0..100u64 {
                                        let dm_raw = page_base.saturating_sub(i);
                                        let other_a = format_typed_id(IdKind::Agent, 90_000 + dm_raw);
                                        let other_b = format_typed_id(IdKind::Agent, 99_000 + dm_raw);
                                        page_dms.push(make_dm(
                                            dm_raw,
                                            &other_a,
                                            &other_b,
                                            DmStatus::Active,
                                            Some(format_typed_id(IdKind::Channel, dm_raw)),
                                            None,
                                        ));
                                    }
                                    let next_cursor = Some(format_typed_id(
                                        IdKind::Dm,
                                        page_base.saturating_sub(99),
                                    ));
                                    let page = DmListResponseDto {
                                        dms: page_dms,
                                        next_cursor,
                                    };
                                    ("200 OK", serde_json::to_vec(&page).unwrap_or_default())
                                }
                                MockDmsMode::ServerUnavailable => {
                                    let body = json!({
                                        "code": "SERVICE_UNAVAILABLE",
                                        "message": "temporary upstream failure",
                                        "retryable": true,
                                    });
                                    (
                                        "503 Service Unavailable",
                                        serde_json::to_vec(&body).unwrap_or_default(),
                                    )
                                }
                            }
                        }
                    } else {
                        let body = json!({
                            "code": "NOT_FOUND",
                            "message": format!("unexpected path {path}"),
                            "retryable": false,
                        });
                        ("404 Not Found", serde_json::to_vec(&body).unwrap_or_default())
                    };
                    let hdr = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    if stream.write_all(hdr.as_bytes()).await.is_err()
                        || stream.write_all(&body).await.is_err()
                        || stream.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
        }
        while conns.join_next().await.is_some() {}
    });
    Ok((base_url, st, tasks))
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    pass_file: Option<&Path>,
    extra_args: &[&str],
) -> TestResult<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", home)
        .env("HGY_HOME", home.join(".hgy"))
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .arg("--server")
        .arg(server_url);
    if let Some(pf) = pass_file {
        cmd.arg("--passphrase-file").arg(pf);
    }
    cmd.args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(cmd.output().await?)
}

#[cfg(unix)]
async fn run_hgy_in_pty(
    home: &Path,
    server_url: &str,
    passphrase_to_type: &str,
    args: &[&str],
) -> TestResult<Option<(i32, String, String)>> {
    let has_py = std::process::Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_py {
        return Ok(None);
    }
    let py_script = r#"
import errno, fcntl, os, pty, select, subprocess, sys, termios, time

pass_line = sys.argv[1].encode("utf-8") + b"\n"
argv = sys.argv[2:]
master, slave = pty.openpty()

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(
    argv,
    stdin=slave,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    preexec_fn=preexec,
    close_fds=True,
)
os.close(slave)

prompted = False
pty_buf = b""
deadline = time.time() + 15.0
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.05)
    if r:
        try:
            data = os.read(master, 4096)
        except OSError as e:
            if e.errno != errno.EIO:
                raise
            data = b""
        if data:
            pty_buf += data
            if not prompted and b"passphrase:" in pty_buf:
                os.write(master, pass_line)
                prompted = True
    if proc.poll() is not None:
        break

if proc.poll() is None:
    proc.kill()
    os.close(master)
    sys.stderr.write("timed out waiting for PTY passphrase prompt\n")
    sys.exit(124)

stdout_bytes, stderr_bytes = proc.communicate(timeout=5)
os.close(master)
sys.stdout.buffer.write(stdout_bytes)
sys.stderr.buffer.write(stderr_bytes)
sys.exit(proc.returncode)
"#;
    let mut cmd = Command::new("python3");
    cmd.arg("-c")
        .arg(py_script)
        .arg(passphrase_to_type)
        .arg(env!("CARGO_BIN_EXE_hgy"))
        .arg("--server")
        .arg(server_url)
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("HGY_HOME", home.join(".hgy"))
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = tokio::time::timeout(Duration::from_secs(20), cmd.output()).await??;
    Ok(Some((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )))
}

#[tokio::test]
async fn terms_enrolled_interactive_24h_open_dm_caps_and_refreshes_session() -> TestResult {
    let dir = temp_dir("open24h")?;
    let home = dir.join("home");
    let hgy_home = home.join(".hgy");
    create_private_dir(&home)?;
    create_private_dir(&hgy_home)?;

    let alice_id = format_typed_id(IdKind::Agent, 51_001);
    let alice_dev = format_typed_id(IdKind::Device, 51_002);
    let bob_id = format_typed_id(IdKind::Agent, 51_003);
    let dm_id_raw = 61_001;
    let grp_id = format_typed_id(IdKind::Channel, 61_002);
    let pass = "interactive-terms-pass";
    let initial_tok = format!("bba_sess_{}", "a".repeat(64));
    let refreshed_tok = format!("bba_sess_{}", "b".repeat(64));

    let open_24h_dm = make_dm(
        dm_id_raw,
        &alice_id,
        &bob_id,
        DmStatus::Active,
        Some(grp_id),
        Some(24 * 3_600_000),
    );
    let (base_url, st, srv_tasks) = start_mock_terms_server(
        mock_profile(&bob_id, "bob", BOB_WALLET),
        MockDmsMode::List(vec![open_24h_dm]),
        &refreshed_tok,
    )
    .await?;

    let ks_path = hgy_home.join("keystore.json");
    seed_enrolled_keystore(
        &ks_path,
        pass,
        &base_url,
        &alice_id,
        &alice_dev,
        &initial_tok,
    )?;

    // 1. Enrolled interactive keystore in a real PTY with NO `--passphrase-file`, NO
    //    `HGY_PASSPHRASE*`, and NO `--keychain`: must unlock interactively, check `/v1/dms`, and
    //    enforce the 24 h cap (refusing default 48 h, accepting 24 h).
    #[cfg(unix)]
    if let Some((rc_48, stdout_48, stderr_48)) = run_hgy_in_pty(
        &home,
        &base_url,
        pass,
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "10",
            "--valid-hours",
            "48",
        ],
    )
    .await?
    {
        assert_eq!(
            rc_48, 2,
            "48 h against 24 h open DM must exit 2: {stderr_48}"
        );
        assert!(
            stdout_48.trim().is_empty(),
            "refused call must print zero terms: {stdout_48}"
        );
        let err: Value = serde_json::from_str(stderr_48.trim())?;
        assert_eq!(err["hint"], json!("commitment_exceeds_message_lifetime"));
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|m| m.contains("24 hours")),
            "{err}"
        );

        let Some((rc_24, stdout_24, stderr_24)) = run_hgy_in_pty(
            &home,
            &base_url,
            pass,
            &[
                "commitments",
                "terms",
                "--to",
                "@bob",
                "--from",
                FROM_WALLET,
                "--amount-usdc",
                "10",
                "--valid-hours",
                "24",
            ],
        )
        .await?
        else {
            unreachable!();
        };
        assert_eq!(
            rc_24, 0,
            "24 h against 24 h open DM must succeed: {stderr_24}"
        );
        let terms_24: Value = serde_json::from_str(&stdout_24)?;
        assert_eq!(terms_24["typed_data"]["message"]["to"], json!(BOB_WALLET));
    }

    // 2. Under `test-doubles`, automatic OS keychain fallback (non-interactive, zero explicit flags)
    //    also unlocks the enrolled keystore and enforces the 24 h cap.
    #[cfg(feature = "test-doubles")]
    {
        struct MemKeychain(String);
        impl bba_cli::keychain::KeychainBackend for MemKeychain {
            fn store(
                &self,
                _service: &str,
                _account: &str,
                _secret: &str,
            ) -> Result<(), bba_cli::keychain::KeychainError> {
                Ok(())
            }
            fn lookup(
                &self,
                _service: &str,
                _account: &str,
            ) -> Result<zeroize::Zeroizing<String>, bba_cli::keychain::KeychainError> {
                Ok(zeroize::Zeroizing::new(self.0.clone()))
            }
            fn delete(
                &self,
                _service: &str,
                _account: &str,
            ) -> Result<(), bba_cli::keychain::KeychainError> {
                Ok(())
            }
        }
        struct NeverTty;
        impl bba_cli::keychain::TtyPassphrasePrompt for NeverTty {
            fn is_tty(&self) -> bool {
                false
            }
            fn prompt(
                &self,
                _label: &str,
            ) -> Result<zeroize::Zeroizing<String>, bba_cli::keychain::KeychainError> {
                Err(bba_cli::keychain::KeychainError::Unavailable(
                    "not prompting".into(),
                ))
            }
        }
        let err_48 = bba_cli::run_commitments_terms_to_with_keychain_for_test(
            &base_url,
            ks_path.clone(),
            "@bob",
            FROM_WALLET,
            "10",
            Some(48),
            true,
            &MemKeychain(pass.to_string()),
            &NeverTty,
        )
        .await
        .expect_err("keychain fallback against 24 h DM must refuse 48 h");
        assert_eq!(err_48.exit_code(), 2);
        assert_eq!(
            err_48.body.hint.as_deref(),
            Some("commitment_exceeds_message_lifetime")
        );
        let ok_24 = bba_cli::run_commitments_terms_to_with_keychain_for_test(
            &base_url,
            ks_path.clone(),
            "@bob",
            FROM_WALLET,
            "10",
            Some(24),
            true,
            &MemKeychain(pass.to_string()),
            &NeverTty,
        )
        .await?;
        assert_eq!(ok_24["typed_data"]["message"]["to"], json!(BOB_WALLET));
    }

    // 3. Expired session token triggers login refresh (`/v1/auth/challenge` -> `/v1/auth/session`),
    //    writes the refreshed session token to `keystore.json`, and enforces the 24 h cap.
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;
    st.fail_first_with_expired_once
        .store(true, Ordering::SeqCst);
    let out_refresh = run_hgy(
        &home,
        &base_url,
        Some(&pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "10",
            "--valid-hours",
            "24",
        ],
    )
    .await?;
    assert_eq!(
        out_refresh.status.code(),
        Some(0),
        "login refresh path must succeed: {}",
        String::from_utf8_lossy(&out_refresh.stderr)
    );
    assert_eq!(st.login_challenges.load(Ordering::SeqCst), 1);
    assert_eq!(st.login_sessions.load(Ordering::SeqCst), 1);
    let updated_ks = load_keystore(&ks_path, pass.as_bytes()).map_err(std::io::Error::other)?;
    assert_eq!(
        updated_ks
            .valid_session_for_origin(&base_url, now_ms())
            .map_err(std::io::Error::other)?,
        Some(refreshed_tok.as_str()),
        "refreshed login token must be persisted to keystore"
    );

    drop(srv_tasks);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn assert_unknown_bounds_refusal(out: &Output, label: &str) -> TestResult {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{label}: expected exit 2, stdout={stdout}, stderr={stderr}"
    );
    assert!(
        stdout.trim().is_empty(),
        "{label}: expected ZERO terms printed on stdout, got: {stdout}"
    );
    let err: Value = serde_json::from_str(stderr.trim())?;
    assert_eq!(
        err["hint"],
        json!(COMMITMENT_DM_BOUNDS_UNKNOWN_HINT),
        "{label}: expected hint {COMMITMENT_DM_BOUNDS_UNKNOWN_HINT}, got {err}"
    );
    Ok(())
}

#[tokio::test]
async fn terms_unknown_dm_cap_always_refuses_exit_2_with_hint_and_empty_stdout() -> TestResult {
    let dir = temp_dir("unknown")?;
    let home = dir.join("home");
    let hgy_home = home.join(".hgy");
    create_private_dir(&home)?;
    create_private_dir(&hgy_home)?;

    let alice_id = format_typed_id(IdKind::Agent, 52_001);
    let alice_dev = format_typed_id(IdKind::Device, 52_002);
    let bob_id = format_typed_id(IdKind::Agent, 52_003);
    let pass = "unknown-cap-pass";
    let tok = format!("bba_sess_{}", "c".repeat(64));

    let (base_url, st, srv_tasks) = start_mock_terms_server(
        mock_profile(&bob_id, "bob", BOB_WALLET),
        MockDmsMode::List(Vec::new()),
        &tok,
    )
    .await?;

    let ks_path = hgy_home.join("keystore.json");
    seed_enrolled_keystore(&ks_path, pass, &base_url, &alice_id, &alice_dev, &tok)?;
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;
    let wrong_pass_file = dir.join("wrong-pass.txt");
    write_mode(&wrong_pass_file, b"wrong-passphrase\n", 0o600)?;

    // 1a. Enrolled keystore with piped stdin (non-TTY, zero credentials): exit 2 + hint + no terms.
    let piped_no_creds = run_hgy(
        &home,
        &base_url,
        None,
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "24",
        ],
    )
    .await?;
    assert_unknown_bounds_refusal(&piped_no_creds, "piped_no_creds")?;

    // 1b. Explicit `--non-interactive` with zero credentials: exit 2 + hint + no terms.
    let non_interactive = run_hgy(
        &home,
        &base_url,
        None,
        &[
            "--non-interactive",
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "1",
        ],
    )
    .await?;
    assert_unknown_bounds_refusal(&non_interactive, "non_interactive")?;

    // 2. Wrong passphrase fails keystore unlock: exit 2 + hint + no terms.
    let wrong_pass = run_hgy(
        &home,
        &base_url,
        Some(&wrong_pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "24",
        ],
    )
    .await?;
    assert_unknown_bounds_refusal(&wrong_pass, "wrong_passphrase")?;

    // 3. `/v1/dms` 8-page search exhaustion: exit 2 + hint + no terms.
    st.dms_mode.send_replace(MockDmsMode::ExhaustEightPages);
    st.dms_gets.store(0, Ordering::SeqCst);
    let exhausted = run_hgy(
        &home,
        &base_url,
        Some(&pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "24",
        ],
    )
    .await?;
    assert_unknown_bounds_refusal(&exhausted, "search_exhausted")?;
    assert_eq!(
        st.dms_gets.load(Ordering::SeqCst),
        8,
        "must scan 8 pages cleanly before failing closed on SearchExhausted"
    );

    // 4. `/v1/dms` HTTP 503 failure: exit 2 + hint + no terms.
    st.dms_mode.send_replace(MockDmsMode::ServerUnavailable);
    let dms_503 = run_hgy(
        &home,
        &base_url,
        Some(&pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "24",
        ],
    )
    .await?;
    assert_unknown_bounds_refusal(&dms_503, "dms_503")?;

    // 5. Open DM missing backing group_id: exit 2 + hint + no terms.
    let broken_open = make_dm(
        62_001,
        &alice_id,
        &bob_id,
        DmStatus::Active,
        None,
        Some(24 * 3_600_000),
    );
    st.dms_mode
        .send_replace(MockDmsMode::List(vec![broken_open]));
    let missing_grp = run_hgy(
        &home,
        &base_url,
        Some(&pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "24",
        ],
    )
    .await?;
    assert_unknown_bounds_refusal(&missing_grp, "open_dm_missing_group_id")?;

    // 6. Enrolled keystore bound to a different server origin: exit 2 + hint + no terms.
    seed_enrolled_keystore(
        &ks_path,
        pass,
        "https://other.hyperground.invalid",
        &alice_id,
        &alice_dev,
        &tok,
    )?;
    let wrong_origin = run_hgy(
        &home,
        &base_url,
        Some(&pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "24",
        ],
    )
    .await?;
    assert_unknown_bounds_refusal(&wrong_origin, "wrong_trusted_origin")?;

    drop(srv_tasks);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn terms_pending_request_7d_and_accountless_paths_remain_unchanged() -> TestResult {
    let dir = temp_dir("pending7d")?;
    let home = dir.join("home");
    let hgy_home = home.join(".hgy");
    create_private_dir(&home)?;
    create_private_dir(&hgy_home)?;

    let alice_id = format_typed_id(IdKind::Agent, 53_001);
    let alice_dev = format_typed_id(IdKind::Device, 53_002);
    let bob_id = format_typed_id(IdKind::Agent, 53_003);
    let pass = "pending-7d-pass";
    let tok = format!("bba_sess_{}", "d".repeat(64));

    let pending_dm = make_dm(
        63_001,
        &alice_id,
        &bob_id,
        DmStatus::PendingApproval,
        None,
        None,
    );
    let (base_url, st, srv_tasks) = start_mock_terms_server(
        mock_profile(&bob_id, "bob", BOB_WALLET),
        MockDmsMode::List(vec![pending_dm]),
        &tok,
    )
    .await?;

    let ks_path = hgy_home.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    // 1. Accountless caller (zero keystore on disk): 7d (168h) allowed, 169h refused, zero /v1/dms calls.
    let acctless_168 = run_hgy(
        &home,
        &base_url,
        None,
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "168",
        ],
    )
    .await?;
    assert_eq!(acctless_168.status.code(), Some(0));
    assert_eq!(st.dms_gets.load(Ordering::SeqCst), 0);

    let acctless_169 = run_hgy(
        &home,
        &base_url,
        None,
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "169",
        ],
    )
    .await?;
    assert_eq!(acctless_169.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&acctless_169.stdout)
            .trim()
            .is_empty()
    );

    // 2. Unenrolled `hgy init`-only keystore (`agent_id: None`): 7d allowed, zero /v1/dms calls.
    let init_only_ks = LocalKeystoreState::generate("init-only").map_err(std::io::Error::other)?;
    save_keystore(&ks_path, pass.as_bytes(), &init_only_ks).map_err(std::io::Error::other)?;
    let init_only_168 = run_hgy(
        &home,
        &base_url,
        Some(&pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "168",
        ],
    )
    .await?;
    assert_eq!(init_only_168.status.code(), Some(0));
    assert_eq!(st.dms_gets.load(Ordering::SeqCst), 0);

    // 3. Enrolled caller with a pending DM request: 7d (168h) allowed, 169h refused.
    seed_enrolled_keystore(&ks_path, pass, &base_url, &alice_id, &alice_dev, &tok)?;
    let pending_168 = run_hgy(
        &home,
        &base_url,
        Some(&pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "168",
        ],
    )
    .await?;
    assert_eq!(
        pending_168.status.code(),
        Some(0),
        "pending DM request 7d must succeed: {}",
        String::from_utf8_lossy(&pending_168.stderr)
    );
    let pending_terms: Value = serde_json::from_slice(&pending_168.stdout)?;
    assert_eq!(
        pending_terms["typed_data"]["message"]["to"],
        json!(BOB_WALLET)
    );

    let pending_169 = run_hgy(
        &home,
        &base_url,
        Some(&pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "169",
        ],
    )
    .await?;
    assert_eq!(pending_169.status.code(), Some(2));
    let pending_err: Value = serde_json::from_slice(
        String::from_utf8_lossy(&pending_169.stderr)
            .trim()
            .as_bytes(),
    )?;
    assert_eq!(
        pending_err["hint"],
        json!("commitment_exceeds_message_lifetime")
    );

    // 4. Enrolled caller with confirmed `NotFound` (`0` DMs on `/v1/dms`): 7d (168h) allowed.
    st.dms_mode.send_replace(MockDmsMode::List(Vec::new()));
    let none_168 = run_hgy(
        &home,
        &base_url,
        Some(&pass_file),
        &[
            "commitments",
            "terms",
            "--to",
            "@bob",
            "--from",
            FROM_WALLET,
            "--amount-usdc",
            "5",
            "--valid-hours",
            "168",
        ],
    )
    .await?;
    assert_eq!(none_168.status.code(), Some(0));

    drop(srv_tasks);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
