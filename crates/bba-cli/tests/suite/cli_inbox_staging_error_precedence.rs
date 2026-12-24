//! Verifies `hgy inbox` exit-error precedence when burned-on-read MLS staging fails locally
//! (for example `CONFLICT: mls-state.enc belongs to a different device or origin`):
//! - When a continuation page fetch fails (`503 SERVICE_UNAVAILABLE`), the staging failure never
//!   outranks the fetch's own error: the burned item still goes to encrypted local recovery,
//!   stdout preserves the sealed ciphertext, stderr prints one warning line about the staging
//!   failure alongside the fetch error and resume cursor, and `hgy` exits with the fetch's code
//!   (`1`), in both plain-text and `--json` modes.
//! - When the fetch itself succeeds (`200 OK`), the local staging error still surfaces as exit
//!   code `2` (`INVALID_INPUT` / `CONFLICT`) while preserving stdout and encrypted recovery.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "CLI E2E test assertions"
)]

use bba_cli::inbox_recovery::{
    InboxRecoveryContext, UNSTAGED_BURNED_REASON, load_recovered_inbox_items_for_lane,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state, save_mls_state_locked};
use bba_crypto::RootIdentity;
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmListResponseDto, ErrorCode, IdKind, SealedInboxItemDto,
    b64_encode, format_typed_id,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bba-staging-err-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hgy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hgy")
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn format_imf_fixdate(unix_ms: u64) -> String {
    let secs = unix_ms / 1_000;
    let days = i64::try_from(secs / 86_400).unwrap();
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).unwrap();
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    let dow_idx = usize::try_from((days + 4).rem_euclid(7)).unwrap();
    const DOW: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DOW[dow_idx],
        day,
        MON[usize::try_from(month - 1).unwrap()],
        year,
        hour,
        min,
        sec
    )
}

#[derive(Clone)]
struct MockInboxConfig {
    page0_items: Vec<SealedInboxItemDto>,
    page0_next_cursor: Option<String>,
    page1_status_503: bool,
}

async fn start_mock_server(
    listener: TcpListener,
    cfg: MockInboxConfig,
) -> (oneshot::Sender<()>, JoinSet<()>) {
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut req_parts = req_line.split_whitespace();
                    let method = req_parts.next().unwrap_or("GET").to_string();
                    let path = req_parts.next().unwrap_or("/").to_string();
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                    }
                    let (path_no_query, query) = match path.split_once('?') {
                        Some((p, q)) => (p, q),
                        None => (path.as_str(), ""),
                    };
                    let date_hdr = format_imf_fixdate(now_unix_ms());
                    if method == "HEAD" && path_no_query == "/v1" {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let (status, reason, extra_headers, body) = if path_no_query == "/v1/inbox" {
                        if query.contains("since=") && cfg.page1_status_503 {
                            let mut err = ApiErrorBody::new(
                                ErrorCode::ServiceUnavailable,
                                "upstream inbox page temporarily unavailable",
                            );
                            err.retryable = true;
                            (
                                503u16,
                                "Service Unavailable",
                                String::new(),
                                serde_json::to_vec(&err).unwrap(),
                            )
                        } else {
                            let extra = match &cfg.page0_next_cursor {
                                Some(cursor) => format!(
                                    "X-BBA-Has-More: true\r\nX-BBA-Next-Cursor: {cursor}\r\n"
                                ),
                                None => "X-BBA-Has-More: false\r\n".to_string(),
                            };
                            (
                                200u16,
                                "OK",
                                extra,
                                serde_json::to_vec(&cfg.page0_items).unwrap(),
                            )
                        }
                    } else if path_no_query == "/v1/dms" {
                        (
                            200u16,
                            "OK",
                            String::new(),
                            serde_json::to_vec(&DmListResponseDto {
                                dms: Vec::new(),
                                next_cursor: None,
                            })
                            .unwrap(),
                        )
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                        (
                            404u16,
                            "Not Found",
                            String::new(),
                            serde_json::to_vec(&err).unwrap(),
                        )
                    };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });
    (stop_tx, tasks)
}

fn seed_mismatched_mls_state(mls_path: &Path, pass: &[u8], agent_id: &str, device_id: &str) {
    let signer = RootIdentity::generate().expect("generate mls signer");
    let lock = acquire_mls_state_lock(mls_path).expect("acquire mls lock");
    let mut loaded = load_or_init_mls_state(
        mls_path,
        pass,
        agent_id,
        device_id,
        "http://127.0.0.1:1",
        &signer,
        now_unix_ms(),
        &lock,
    )
    .expect("init foreign-origin mls state");
    save_mls_state_locked(mls_path, pass, &mut loaded.state, &lock)
        .expect("persist foreign-origin mls state");
}

fn make_burned_mls_item(
    chn_id: &str,
    event_raw: u64,
    msg_raw: u64,
    at_ms: u64,
) -> SealedInboxItemDto {
    SealedInboxItemDto {
        event_id: format_typed_id(IdKind::Event, event_raw),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: at_ms,
        expires_at_ms: at_ms + 3_600_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(format!("burned-mls-envelope-{event_raw}").as_bytes()),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(chn_id.to_string()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(true),
        disappearing: Some(true),
        msg_id: Some(format_typed_id(IdKind::Event, msg_raw)),
    }
}

#[tokio::test]
async fn staging_failure_never_outranks_continuation_fetch_error_in_text_and_json() {
    for json_mode in [false, true] {
        let dir = TempTestDir::new(if json_mode { "cont-json" } else { "cont-text" });
        let pass = "staging-precedence-pass-42";
        let ks_path = dir.path().join("keystore.json");
        let mls_path = dir.path().join("mls-state.enc");

        let bob_id = format_typed_id(IdKind::Agent, 9_101);
        let bob_dev = format_typed_id(IdKind::Device, 9_201);
        let chn_id = format_typed_id(IdKind::Channel, 9_301);
        let now = now_unix_ms();
        let burned = make_burned_mls_item(&chn_id, 98_001, 98_101, now);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let base_url = format!("http://{}", listener.local_addr().expect("local addr"));
        let (stop_tx, mut tasks) = start_mock_server(
            listener,
            MockInboxConfig {
                page0_items: vec![burned.clone()],
                page0_next_cursor: Some("cur_page2".to_string()),
                page1_status_503: true,
            },
        )
        .await;

        let mut ks = LocalKeystoreState::generate("bob-dev").expect("generate keystore");
        ks.agent_id = Some(bob_id.clone());
        ks.device_id = Some(bob_dev.clone());
        ks.bind_trusted_origin(&base_url, true)
            .expect("bind origin");
        ks.set_session(
            &base_url,
            format!("bba_sess_{}", "a".repeat(64)),
            now + 3_600_000,
        );
        save_keystore(&ks_path, pass.as_bytes(), &ks).expect("save keystore");

        // Pre-seed mls-state.enc bound to a different origin so staging fails with CONFLICT.
        seed_mismatched_mls_state(&mls_path, pass.as_bytes(), &bob_id, &bob_dev);

        let mut args = vec![
            "--server",
            base_url.as_str(),
            "--keystore",
            ks_path.to_str().unwrap(),
            "--mls-state",
            mls_path.to_str().unwrap(),
            "inbox",
            "--lane",
            "dm",
            "--limit",
            "200",
        ];
        if json_mode {
            args.push("--json");
        }
        let out = Command::new(hgy_bin())
            .env_clear()
            .env("HGY_PASSPHRASE", pass)
            .env("HOME", dir.path())
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args(&args)
            .output()
            .await
            .expect("spawn hgy");

        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let stderr_str = String::from_utf8_lossy(&out.stderr);

        // Fetch's own 503 SERVICE_UNAVAILABLE (exit 1) must win over local MLS CONFLICT (exit 2).
        assert_eq!(
            out.status.code(),
            Some(1),
            "json={json_mode}: continuation 503 must exit 1, not local CONFLICT exit 2\nstdout={stdout_str}\nstderr={stderr_str}"
        );

        // Stdout must still preserve the burned item's sealed ciphertext intact.
        if json_mode {
            let emitted: Vec<Value> = serde_json::from_str(&stdout_str)
                .unwrap_or_else(|e| panic!("invalid JSON stdout: {e}\n{stdout_str}"));
            assert!(
                emitted
                    .iter()
                    .any(|v| v["ciphertext_b64"].as_str() == Some(burned.ciphertext_b64.as_str())),
                "JSON stdout must preserve burned ciphertext: {stdout_str}"
            );
        } else {
            assert!(
                stdout_str.contains(&burned.ciphertext_b64),
                "plain-text stdout must preserve burned ciphertext: {stdout_str}"
            );
        }

        // The burned item must still be persisted to encrypted local recovery.
        let rec_ctx = InboxRecoveryContext {
            keystore_path: &ks_path,
            passphrase: pass.as_bytes(),
            agent_id: &bob_id,
            device_id: &bob_dev,
            trusted_origin: &base_url,
            now_ms: now_unix_ms(),
        };
        let recovered =
            load_recovered_inbox_items_for_lane(&rec_ctx, "dm", None).expect("load recovery store");
        assert!(
            recovered.iter().any(|row| {
                row.item.event_id == burned.event_id && row.reason == UNSTAGED_BURNED_REASON
            }),
            "json={json_mode}: burned item must be saved in encrypted recovery: {:?}",
            recovered
                .iter()
                .map(|r| (&r.item.event_id, &r.reason))
                .collect::<Vec<_>>()
        );

        // Stderr must surface the 503 fetch error + resume cursor AND exactly one warning line
        // about the local staging failure.
        assert!(
            stderr_str.contains("SERVICE_UNAVAILABLE")
                && stderr_str.contains("upstream inbox page temporarily unavailable")
                && stderr_str.contains("--since cur_page2"),
            "json={json_mode}: stderr must carry 503 fetch error and resume cursor:\n{stderr_str}"
        );
        let warning_lines: Vec<&str> = stderr_str
            .lines()
            .filter(|line| {
                line.contains(
                    "warning: burned MLS inbox item(s) were not staged in local MLS state (",
                )
            })
            .collect();
        assert_eq!(
            warning_lines.len(),
            1,
            "json={json_mode}: expected exactly one staging warning line on stderr:\n{stderr_str}"
        );
        assert!(
            warning_lines[0].contains("CONFLICT: mls-state.enc")
                && warning_lines[0].contains("keep this output, it may be the only copy"),
            "json={json_mode}: staging warning line must include the MLS error and keep-output guidance:\n{}",
            warning_lines[0]
        );
        if json_mode {
            for line in stderr_str.lines().filter(|l| !l.trim().is_empty()) {
                let parsed: Value = serde_json::from_str(line)
                    .unwrap_or_else(|e| panic!("non-JSON stderr line under --json: {e}: {line}"));
                if line == warning_lines[0] {
                    assert_eq!(parsed["level"].as_str(), Some("warn"));
                }
            }
        }

        let _ = stop_tx.send(());
        while tasks.join_next().await.is_some() {}
    }
}

#[tokio::test]
async fn staging_failure_still_exits_2_when_fetch_succeeds_200_ok() {
    for json_mode in [false, true] {
        let dir = TempTestDir::new(if json_mode { "ok-json" } else { "ok-text" });
        let pass = "staging-ok-control-pass-42";
        let ks_path = dir.path().join("keystore.json");
        let mls_path = dir.path().join("mls-state.enc");

        let bob_id = format_typed_id(IdKind::Agent, 9_401);
        let bob_dev = format_typed_id(IdKind::Device, 9_501);
        let chn_id = format_typed_id(IdKind::Channel, 9_601);
        let now = now_unix_ms();
        let burned = make_burned_mls_item(&chn_id, 98_201, 98_301, now);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let base_url = format!("http://{}", listener.local_addr().expect("local addr"));
        let (stop_tx, mut tasks) = start_mock_server(
            listener,
            MockInboxConfig {
                page0_items: vec![burned.clone()],
                page0_next_cursor: None,
                page1_status_503: false,
            },
        )
        .await;

        let mut ks = LocalKeystoreState::generate("bob-dev").expect("generate keystore");
        ks.agent_id = Some(bob_id.clone());
        ks.device_id = Some(bob_dev.clone());
        ks.bind_trusted_origin(&base_url, true)
            .expect("bind origin");
        ks.set_session(
            &base_url,
            format!("bba_sess_{}", "b".repeat(64)),
            now + 3_600_000,
        );
        save_keystore(&ks_path, pass.as_bytes(), &ks).expect("save keystore");

        seed_mismatched_mls_state(&mls_path, pass.as_bytes(), &bob_id, &bob_dev);

        let mut args = vec![
            "--server",
            base_url.as_str(),
            "--keystore",
            ks_path.to_str().unwrap(),
            "--mls-state",
            mls_path.to_str().unwrap(),
            "inbox",
            "--lane",
            "dm",
            "--limit",
            "200",
        ];
        if json_mode {
            args.push("--json");
        }
        let out = Command::new(hgy_bin())
            .env_clear()
            .env("HGY_PASSPHRASE", pass)
            .env("HOME", dir.path())
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args(&args)
            .output()
            .await
            .expect("spawn hgy");

        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let stderr_str = String::from_utf8_lossy(&out.stderr);

        // With no fetch error, a broken/mismatched mls-state.enc still exits 2 (INVALID_INPUT).
        assert_eq!(
            out.status.code(),
            Some(2),
            "json={json_mode}: 200 OK fetch with mismatched mls-state.enc must still exit 2\nstdout={stdout_str}\nstderr={stderr_str}"
        );
        assert!(
            stderr_str.contains("INVALID_INPUT") && stderr_str.contains("CONFLICT: mls-state.enc"),
            "json={json_mode}: stderr must surface INVALID_INPUT/CONFLICT:\n{stderr_str}"
        );
        // The refusal carries the code that `hgy` itself decides by.
        assert!(
            stderr_str.contains("mls_state_other_device_or_origin"),
            "json={json_mode}: stderr must carry the hint code:\n{stderr_str}"
        );
        assert!(
            stdout_str.contains(&burned.ciphertext_b64),
            "json={json_mode}: stdout must still preserve burned ciphertext:\n{stdout_str}"
        );

        let rec_ctx = InboxRecoveryContext {
            keystore_path: &ks_path,
            passphrase: pass.as_bytes(),
            agent_id: &bob_id,
            device_id: &bob_dev,
            trusted_origin: &base_url,
            now_ms: now_unix_ms(),
        };
        let recovered =
            load_recovered_inbox_items_for_lane(&rec_ctx, "dm", None).expect("load recovery store");
        assert!(
            recovered.iter().any(|row| {
                row.item.event_id == burned.event_id && row.reason == UNSTAGED_BURNED_REASON
            }),
            "json={json_mode}: burned item must be saved in encrypted recovery: {:?}",
            recovered
                .iter()
                .map(|r| (&r.item.event_id, &r.reason))
                .collect::<Vec<_>>()
        );

        let _ = stop_tx.send(());
        while tasks.join_next().await.is_some() {}
    }
}
