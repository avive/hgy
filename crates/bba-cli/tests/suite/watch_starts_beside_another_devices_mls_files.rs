//! `hgy watch` checks this device's files before it opens the stream. An `mls-state.enc` that another
//! device wrote, such as one that stayed behind when the agent got a new device, is not this device's to
//! use: watch refuses to start and says so. With a state file of its own it starts. The burned-watch
//! spool of the other device stays as it was. That spool without an MLS state beside it is refused too.

#![cfg(feature = "test-doubles")]

use crate::common::files::now_unix_ms;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{
    BurnedWatchSpoolEntry, acquire_mls_state_lock, append_burned_watch_spool_entry,
    burned_watch_spool_path, load_or_init_mls_state, save_mls_state_locked,
};
use bba_crypto::RootIdentity;
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, ErrorCode, IdKind, SealedInboxItemDto, b64_encode, format_typed_id,
};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hgy-watch-other-device-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self(fs::canonicalize(&dir)?))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A server whose event stream is empty and whose other routes answer `404`.
async fn serve_empty_stream(listener: TcpListener, mut shutdown: oneshot::Receiver<()>) {
    loop {
        let mut sock = tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok((sock, _)) => sock,
                Err(_) => break,
            },
        };
        let mut buf = [0u8; 8192];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            continue;
        }
        let req = String::from_utf8_lossy(&buf[..n]);
        let target = req
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or("/");
        let path = target.split('?').next().unwrap_or(target);
        let versions = format!(
            "Hg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n"
        );
        let resp = if path == "/v1/events/stream" {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{versions}\r\n"
            )
        } else {
            let body = serde_json::to_string(&ApiErrorBody::new(
                ErrorCode::NotFound,
                format!("absent {path}"),
            ))
            .unwrap_or_default();
            format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{versions}\r\n{body}",
                body.len()
            )
        };
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.shutdown().await;
    }
}

#[tokio::test]
async fn watch_refuses_another_devices_state_and_spool_and_starts_with_its_own_state() -> TestResult
{
    let dir = TempDirGuard::new("paired")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    let hgy_home = dir.path().join("hgy-home");
    for d in [&home, &passwd_home, &hgy_home] {
        fs::create_dir_all(d)?;
    }
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass = "other-device-pass";
    let pass_file = dir.path().join("pass.txt");
    fs::write(&pass_file, format!("{pass}\n"))?;
    #[cfg(unix)]
    fs::set_permissions(&pass_file, fs::Permissions::from_mode(0o600))?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(serve_empty_stream(listener, shutdown_rx));

    // This device.
    let agent_id = format_typed_id(IdKind::Agent, 39_101);
    let mut ks = LocalKeystoreState::generate("watch-this-device")?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(format_typed_id(IdKind::Device, 39_102));
    ks.username = Some("hgy_watch_39".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    let now_ms = now_unix_ms();
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&hgy_home.join("keystore.json"), pass.as_bytes(), &ks)?;

    // The MLS state and the spool of the agent's earlier device, under the same passphrase.
    let earlier_device = format_typed_id(IdKind::Device, 39_999);
    let mls_path = hgy_home.join("mls-state.enc");
    {
        let signer = RootIdentity::generate()?;
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &agent_id,
            &earlier_device,
            &server_url,
            &signer,
            now_ms,
            &lock,
        )?;
        save_mls_state_locked(&mls_path, pass.as_bytes(), &mut loaded.state, &lock)?;
    }
    let group_id = format_typed_id(IdKind::Channel, 39_201);
    let event_id = format_typed_id(IdKind::Event, 39_301);
    let msg_id = format_typed_id(IdKind::Event, 39_302);
    append_burned_watch_spool_entry(
        &mls_path,
        pass.as_bytes(),
        &agent_id,
        &earlier_device,
        &server_url,
        BurnedWatchSpoolEntry {
            channel_id: group_id.clone(),
            event_id: event_id.clone(),
            group_msg_id: Some(msg_id.clone()),
            retain_until_ms: now_ms + 900_000,
            server_retain_until_ms: Some(now_ms + 901_000),
            item: SealedInboxItemDto {
                event_id,
                lane: "dm".to_string(),
                silent: false,
                created_at_ms: now_ms,
                expires_at_ms: now_ms,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: b64_encode(&[0x5Au8; 64]),
                device_seals: Vec::new(),
                envelope_kind: Some("mls_group".to_string()),
                context_id: Some(group_id),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: Some(true),
                disappearing: Some(true),
                msg_id: Some(msg_id),
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
        },
        now_ms,
        None,
    )?;
    let spool_path = burned_watch_spool_path(&mls_path);
    let spool_before = fs::read(&spool_path)?;

    let run_watch = |options: &[&str]| {
        tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args(["--server", &server_url, "--json"])
            .args(options)
            .args(["watch", "--once", "--stdout"])
            .output()
    };

    // Both files are the earlier device's.
    let beside_both = run_watch(&[]).await?;
    let stderr = String::from_utf8_lossy(&beside_both.stderr);
    assert_eq!(beside_both.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("mls_state_other_device_or_origin"),
        "{stderr}"
    );
    let command = format!(
        "`hgy --server {server_url} --keystore {} --passphrase-file {} watch --mls-state <own state file>`",
        hgy_home.join("keystore.json").display(),
        pass_file.display(),
    );
    assert!(stderr.contains(&command), "{stderr}");
    assert_eq!(fs::read(&spool_path)?, spool_before);

    // A new file, as the message says.
    let own_state = hgy_home.join("own-state.enc");
    let own_state = own_state.to_str().ok_or("a UTF-8 path")?;
    let with_its_own = run_watch(&["--mls-state", own_state]).await?;
    assert!(
        with_its_own.status.success(),
        "{}",
        String::from_utf8_lossy(&with_its_own.stderr)
    );
    assert_eq!(fs::read(&spool_path)?, spool_before);

    // The spool alone: nothing says whose it is, so watch refuses before it opens the stream.
    fs::remove_file(&mls_path)?;
    let spool_alone = run_watch(&[]).await?;
    let stderr = String::from_utf8_lossy(&spool_alone.stderr);
    assert!(
        !spool_alone.status.success(),
        "watch must refuse another device's spool with no MLS state beside it: {stderr}"
    );
    assert!(
        stderr.contains("burned MLS watch spool preflight failed"),
        "{stderr}"
    );
    assert_eq!(fs::read(&spool_path)?, spool_before);

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
