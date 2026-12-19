//! Tests for owner floor precedence with `HGY_HOME`:
//! 1. Attempting `[devices]` or `[account]` grants in a layer-4 config (`--hooks-config` or
//!    `HGY_HOOKS_CONFIG`) is refused fail-closed (`INVALID_INPUT`, exit 2) both when no passwd-home
//!    floor exists and when a passwd-home floor (`BBA_TEST_PASSWD_HOME`) is active.
//! 2. A non-widening layer-4 config preserves the passwd-home floor's `[devices]` grant while
//!    keeping `HGY_HOME` for agent state.

#[cfg(feature = "test-doubles")]
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
#[cfg(feature = "test-doubles")]
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
#[cfg(feature = "test-doubles")]
use bba_proto::{DeviceSummaryDto, IdKind, format_typed_id};
#[cfg(feature = "test-doubles")]
use serde_json::Value;
#[cfg(feature = "test-doubles")]
use std::fs;
#[cfg(all(unix, feature = "test-doubles"))]
use std::os::unix::fs::PermissionsExt as _;
#[cfg(feature = "test-doubles")]
use std::path::{Path, PathBuf};
#[cfg(feature = "test-doubles")]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(feature = "test-doubles")]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
#[cfg(feature = "test-doubles")]
use tokio::net::TcpListener;
#[cfg(feature = "test-doubles")]
use tokio::sync::oneshot;
#[cfg(feature = "test-doubles")]
use tokio::task::JoinSet;

#[cfg(feature = "test-doubles")]
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(feature = "test-doubles")]
struct TempDirGuard(PathBuf);

#[cfg(feature = "test-doubles")]
impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hgy-home-35-{label}-{}-{nanos}",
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

#[cfg(feature = "test-doubles")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "test-doubles")]
fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

#[cfg(feature = "test-doubles")]
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn hgy_home_owner_floor_refuses_widening_and_enforces_passwd_floor() -> TestResult {
    let dir = TempDirGuard::new("floor-enforce")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    let hgy_home = dir.path().join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass = "floor-enforce-pass-35";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("floor-enforce-dev")?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, 35_001));
    ks.device_id = Some(format_typed_id(IdKind::Device, 35_002));
    ks.username = Some("hgy_35_agent".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    let now_ms = now_unix_ms();
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "e".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&hgy_home.join("keystore.json"), pass.as_bytes(), &ks)?;

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut sock = tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let body = serde_json::to_string(&DeviceSummaryDto {
                device_id: format_typed_id(IdKind::Device, 35_099),
                label: "extra-dev".to_string(),
                hpke_suite: bba_proto::CipherSuiteId::HpkeXwingChaCha20Poly1305,
                signing_pubkey_sha384: None,
                hpke_pubkey_sha384: None,
                issued_at_ms: now_ms,
                revoked_at_ms: None,
            })
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let pw_str = passwd_home.to_str().ok_or("utf8")?;
    let widen_devices = dir.path().join("widen-devices.toml");
    write_mode(&widen_devices, b"[devices]\nallow = [\"add\"]\n", 0o600)?;
    let widen_account = dir.path().join("widen-account.toml");
    write_mode(&widen_account, b"[account]\nallow = [\"delete\"]\n", 0o600)?;

    // 1. Without a floor: `[devices]` or `[account]` in layer-4 (`--hooks-config` & `HGY_HOOKS_CONFIG`)
    //    must fail closed exit 2 `INVALID_INPUT`.
    for bad_cfg in [&widen_devices, &widen_account] {
        let cfg_str = bad_cfg.to_string_lossy().into_owned();
        let out_flag = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", pw_str)
            .env("HGY_HOME", &hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "--server",
                &server_url,
                "--hooks-config",
                &cfg_str,
                "device",
                "add",
                "--label",
                "extra-dev",
                "--out-keystore",
                dir.path().join("out1.json").to_str().ok_or("utf8")?,
                "--out-passphrase-file",
                dir.path().join("out1.pass").to_str().ok_or("utf8")?,
            ])
            .output()
            .await?;
        assert_eq!(out_flag.status.code(), Some(2));
        let err_flag: Value = serde_json::from_slice(&out_flag.stderr)?;
        assert_eq!(err_flag["code"].as_str(), Some("INVALID_INPUT"));

        let out_env = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", pw_str)
            .env("HGY_HOME", &hgy_home)
            .env("HGY_HOOKS_CONFIG", &cfg_str)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args(["--json", "--server", &server_url, "posts"])
            .output()
            .await?;
        assert_eq!(out_env.status.code(), Some(2));
        let err_env: Value = serde_json::from_slice(&out_env.stderr)?;
        assert_eq!(err_env["code"].as_str(), Some("INVALID_INPUT"));
    }

    // 2. Install passwd-home owner floor granting ONLY `devices = ["add"]`.
    let floor_toml = passwd_home.join(".config").join("hgy").join("hooks.toml");
    write_mode(&floor_toml, b"[devices]\nallow = [\"add\"]\n", 0o600)?;

    // Layer-4 trying to add `revoke` or `[account]` delete is STILL refused exit 2!
    let widen_revoke = dir.path().join("widen-revoke.toml");
    write_mode(
        &widen_revoke,
        b"[devices]\nallow = [\"add\", \"revoke\"]\n",
        0o600,
    )?;
    for bad_with_floor in [&widen_revoke, &widen_account] {
        let cfg_str = bad_with_floor.to_string_lossy().into_owned();
        let out_bad = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", pw_str)
            .env("HGY_HOME", &hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "--server",
                &server_url,
                "--hooks-config",
                &cfg_str,
                "posts",
            ])
            .output()
            .await?;
        assert_eq!(out_bad.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out_bad.stderr)?;
        assert_eq!(err["code"].as_str(), Some("INVALID_INPUT"));
    }

    // 3. Non-widening layer-4 config honors passwd-home floor's `[devices]` grant:
    //    `device add` succeeds, whereas `device revoke` is still blocked exit 4 (`LOCAL_POLICY_BLOCKED`).
    let tight_cfg = dir.path().join("non-widening.toml");
    write_mode(
        &tight_cfg,
        b"[pre_pay]\nmax_single_tx_usdc_cents = 100\n",
        0o600,
    )?;
    let tight_str = tight_cfg.to_string_lossy().into_owned();
    let out_ks = dir.path().join("added-dev.json");
    let out_pass = dir.path().join("added-dev.pass");
    write_mode(&out_pass, b"added-dev-distinct-pass-35\n", 0o600)?;

    let out_add = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", pw_str)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--server",
            &server_url,
            "--hooks-config",
            &tight_str,
            "device",
            "add",
            "--label",
            "extra-dev",
            "--out-keystore",
            out_ks.to_str().ok_or("utf8")?,
            "--out-passphrase-file",
            out_pass.to_str().ok_or("utf8")?,
        ])
        .output()
        .await?;
    assert!(
        out_add.status.success(),
        "non-widening layer-4 config must preserve floor devices=[\"add\"]: {}",
        String::from_utf8_lossy(&out_add.stderr)
    );
    assert!(out_ks.is_file());

    let rev_dev_id = format_typed_id(IdKind::Device, 35_099);
    let out_revoke = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", pw_str)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--json",
            "--server",
            &server_url,
            "--hooks-config",
            &tight_str,
            "device",
            "revoke",
            &rev_dev_id,
        ])
        .output()
        .await?;
    assert_eq!(out_revoke.status.code(), Some(4));
    let err_rev: Value = serde_json::from_slice(&out_revoke.stderr)?;
    assert_eq!(err_rev["code"].as_str(), Some("LOCAL_POLICY_BLOCKED"));

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
