//! When `POST /v1/signup/request` times out against a server that never answers, `hgy signup`
//! stores no `pending_signup` entry (and does not bind `trusted_origin`) and tells the agent
//! plainly that a confirmation email may have been mailed and to run `hgy signup` again, press
//! Confirm in the newest email, and run `hgy verify --wait` (or use only the newest fallback code).

use bba_cli::keystore::{PendingSignup, load_keystore, save_keystore};
use serde_json::Value;
use std::path::PathBuf;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn isolated_home(tag: &str) -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-signup-timeout-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

async fn spawn_silent_server() -> std::io::Result<(String, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            conns.spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                // Hold the socket open without replying until the client times out.
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            });
        }
    });
    Ok((format!("http://{addr}"), tasks))
}

#[tokio::test]
async fn signup_timed_out_request_stores_no_pending_entry_and_warns_code_may_be_mailed()
-> TestResult {
    let home = isolated_home("silent")?;
    let ks_path = home.join("keystore.json");
    let pass = "signup-timeout-test-passphrase";
    let (server, _tasks) = spawn_silent_server().await?;

    let init = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HGY_KEYSTORE", &ks_path)
        .args(["init"])
        .output()
        .await?;
    assert_eq!(
        init.status.code(),
        Some(0),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let signup = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_CONNECT_RETRIES", "0")
        .args([
            "--server",
            &server,
            "signup",
            "--email",
            "timeout@example.com",
            "--username",
            "timeout_bot",
        ])
        .output()
        .await?;

    assert_eq!(
        signup.status.code(),
        Some(1),
        "timed-out signup should exit 1, stderr={}",
        String::from_utf8_lossy(&signup.stderr)
    );
    let stderr = String::from_utf8_lossy(&signup.stderr);
    let line = stderr
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| format!("expected JSON error on stderr: {stderr}"))?;
    let err: Value = serde_json::from_str(line)?;
    assert_eq!(err["code"], "SERVICE_UNAVAILABLE", "{err}");
    let combined = format!(
        "{} {}",
        err["message"].as_str().unwrap_or_default(),
        err["hint"].as_str().unwrap_or_default()
    );
    assert!(
        combined.contains("may still have been mailed")
            || combined.contains("may have been mailed"),
        "timeout error must say mail may have been sent: {err}"
    );
    let wait_pos = combined.find("hgy verify --wait");
    let code_pos = combined.find("newest fallback code");
    assert!(
        combined.contains("hgy signup")
            && combined.contains("press Confirm")
            && matches!((wait_pos, code_pos), (Some(w), Some(c)) if w < c),
        "timeout error must point to `hgy signup`, Confirm, and `hgy verify --wait` ahead of fallback code: {err}"
    );

    // Keystore must hold no pending signup entry (and no bound trusted origin).
    let ks = load_keystore(&ks_path, pass.as_bytes()).map_err(|e| format!("load keystore: {e}"))?;
    assert!(
        ks.pending_signup.is_none(),
        "timed-out signup must not store a pending_signup entry"
    );
    assert!(
        ks.effective_trusted_origin().is_none(),
        "timed-out signup must not pin trusted_origin"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[tokio::test]
async fn signup_resend_timed_out_request_recommends_repeating_resend() -> TestResult {
    let home = isolated_home("silent-resend")?;
    let ks_path = home.join("keystore.json");
    let pass = "signup-timeout-resend-passphrase";
    let (server, _tasks) = spawn_silent_server().await?;

    let init = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HGY_KEYSTORE", &ks_path)
        .args(["init"])
        .output()
        .await?;
    assert_eq!(
        init.status.code(),
        Some(0),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Seed an active prior pending signup so plain `hgy signup` would refuse with `signup_pending`,
    // matching the real resend-timeout scenario where the prior token may now be obsolete.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut ks = load_keystore(&ks_path, pass.as_bytes()).map_err(|e| format!("load ks: {e}"))?;
    ks.bind_initial_signup_origin(&server)
        .map_err(|e| format!("bind origin: {e}"))?;
    ks.pending_signup = Some(PendingSignup {
        token: "tok_prior_before_resend_timeout_11".to_string(),
        username: "timeout_resend_bot".to_string(),
        origin: Some(server.clone()),
        expires_at_ms: now_ms.saturating_add(15 * 60 * 1_000),
        verify_attempted_at_ms: None,
        recovery_expires_at_ms: None,
        last_verify_mode: None,
    });
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(|e| format!("save ks: {e}"))?;

    let resend = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_CONNECT_RETRIES", "0")
        .args([
            "--server",
            &server,
            "signup",
            "--resend",
            "--email",
            "timeout-resend@example.com",
            "--username",
            "timeout_resend_bot",
        ])
        .output()
        .await?;

    assert_eq!(
        resend.status.code(),
        Some(1),
        "timed-out signup --resend should exit 1, stderr={}",
        String::from_utf8_lossy(&resend.stderr)
    );
    let stderr = String::from_utf8_lossy(&resend.stderr);
    let line = stderr
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| format!("expected JSON error on stderr: {stderr}"))?;
    let err: Value = serde_json::from_str(line)?;
    assert_eq!(err["code"], "SERVICE_UNAVAILABLE", "{err}");
    let hint = err["hint"].as_str().unwrap_or_default();
    let resend_wait_pos = hint.find("hgy verify --wait");
    let resend_code_pos = hint.find("newest fallback code");
    assert!(
        hint.contains("hgy signup --resend")
            && hint.contains("same arguments")
            && hint.contains("press Confirm")
            && matches!((resend_wait_pos, resend_code_pos), (Some(w), Some(c)) if w < c),
        "resend timeout hint must recommend repeating `hgy signup --resend` with same arguments, Confirm, and `hgy verify --wait` ahead of fallback code: {err}"
    );

    let after = load_keystore(&ks_path, pass.as_bytes()).map_err(|e| format!("reload ks: {e}"))?;
    assert_eq!(
        after.pending_signup.as_ref().map(|p| p.token.as_str()),
        Some("tok_prior_before_resend_timeout_11"),
        "timed-out resend must not overwrite the previously stored pending_signup"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
