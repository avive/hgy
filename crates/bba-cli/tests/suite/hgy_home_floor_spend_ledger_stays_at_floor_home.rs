//! Regression test proving an owner floor's `[pre_pay].spend_ledger_path` stays pinned to
//! `<passwd_home>/.hgy/spend-ledger.json` even when `HGY_HOME` is set or rotated to a brand-new
//! `HGY_HOME`, so setting or changing `HGY_HOME` can NEVER reset a monthly spend cap.

#[cfg(feature = "test-doubles")]
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
#[cfg(feature = "test-doubles")]
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
#[cfg(feature = "test-doubles")]
use bba_proto::{IdKind, PostTipViewDto, format_typed_id};
#[cfg(feature = "test-doubles")]
use serde_json::{Value, json};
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
            "hgy-home-34-{label}-{}-{nanos}",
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
fn make_proof_json(nonce_hex: &str, amount_atomic: &str) -> String {
    json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": "0x2222222222222222222222222222222222222222",
                "value": amount_atomic,
                "validAfter": "0",
                "validBefore": "9999999999",
                "nonce": nonce_hex
            },
            "signature": "0xdeadbeef"
        }
    })
    .to_string()
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn hgy_home_floor_spend_ledger_stays_at_passwd_home_across_hgy_home_rotations() -> TestResult
{
    let dir = TempDirGuard::new("floor-ledger")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    let hgy_home_1 = dir.path().join("hgy-home-1");
    let hgy_home_2 = dir.path().join("hgy-home-2");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    fs::create_dir_all(&hgy_home_1)?;
    fs::create_dir_all(&hgy_home_2)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&hgy_home_1, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home_2, fs::Permissions::from_mode(0o700))?;
    }

    let pass = "floor-ledger-pass-34";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    // Install owner floor in `passwd_home` with `[pre_pay]` monthly limit = 500 cents and NO
    // explicit `spend_ledger_path` (must default to `<passwd_home>/.hgy/spend-ledger.json`).
    let floor_toml = passwd_home.join(".config").join("hgy").join("hooks.toml");
    write_mode(
        &floor_toml,
        b"[pre_pay]\nmax_single_tx_usdc_cents = 500\nmax_monthly_usdc_cents = 500\n",
        0o600,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let post_id = format_typed_id(IdKind::Post, 34_001);
    let mut ks = LocalKeystoreState::generate("floor-ledger-dev")?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, 34_002));
    ks.device_id = Some(format_typed_id(IdKind::Device, 34_003));
    ks.username = Some("hgy_34_agent".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "d".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&hgy_home_1.join("keystore.json"), pass.as_bytes(), &ks)?;
    save_keystore(&hgy_home_2.join("keystore.json"), pass.as_bytes(), &ks)?;

    let payer_id = format_typed_id(IdKind::Agent, 34_002);
    let recipient_id = format_typed_id(IdKind::Agent, 34_099);
    let post_id_srv = post_id.clone();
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
            let tip_view = PostTipViewDto {
                tip_id_hash_hex: "11".repeat(32),
                target_id: post_id_srv.clone(),
                payer_agent_id: payer_id.clone(),
                recipient_agent_id: recipient_id.clone(),
                amount_cents: 400,
                asset: "USDC".to_string(),
                network: "eip155:8453".to_string(),
                tx_hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                transfer_log_index: Some(0),
                verified_at_ms: now_unix_ms(),
            };
            let body = serde_json::to_string(&tip_view).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let pw_str = passwd_home.to_str().ok_or("utf8")?;
    let proof_1 = make_proof_json("0x01", "4000000");

    // 1. Tip #1 (400 cents) under `HGY_HOME = hgy_home_1` commits to `passwd_home/.hgy/spend-ledger.json`.
    let out_tip1 = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", pw_str)
        .env("HGY_HOME", &hgy_home_1)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--json",
            "--server",
            &server_url,
            "tip",
            &post_id,
            "--amount-cents",
            "400",
            "--proof",
            &proof_1,
        ])
        .output()
        .await?;
    assert!(
        out_tip1.status.success(),
        "tip #1 failed: {}",
        String::from_utf8_lossy(&out_tip1.stderr)
    );
    let floor_ledger = passwd_home.join(".hgy").join("spend-ledger.json");
    assert!(
        floor_ledger.is_file(),
        "owner floor spend-ledger.json MUST live under passwd_home/.hgy"
    );
    assert!(
        !hgy_home_1.join("spend-ledger.json").exists(),
        "owner floor spend-ledger.json must NOT be placed inside HGY_HOME"
    );
    assert!(!home.join(".hgy").join("spend-ledger.json").exists());

    // 2. Tip #2 (200 cents -> 400 + 200 > 500 cap) under a DIFFERENT `HGY_HOME = hgy_home_2`
    //    must STILL read `passwd_home/.hgy/spend-ledger.json` and fail closed exit 4!
    let proof_2 = make_proof_json("0x02", "2000000");
    let out_tip2 = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", pw_str)
        .env("HGY_HOME", &hgy_home_2)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--json",
            "--server",
            &server_url,
            "tip",
            &post_id,
            "--amount-cents",
            "200",
            "--proof",
            &proof_2,
        ])
        .output()
        .await?;
    assert_eq!(
        out_tip2.status.code(),
        Some(4),
        "rotating HGY_HOME must NOT reset floor monthly spend ledger: stderr={}",
        String::from_utf8_lossy(&out_tip2.stderr)
    );
    let err_json: Value = serde_json::from_slice(&out_tip2.stderr)?;
    assert_eq!(err_json["code"].as_str(), Some("LOCAL_POLICY_BLOCKED"));

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
