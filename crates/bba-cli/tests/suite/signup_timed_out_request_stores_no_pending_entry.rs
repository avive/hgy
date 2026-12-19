//! When `POST /v1/signup/request` times out against a server that never answers, `hgy signup`
//! stores no `pending_signup` entry (and does not bind `trusted_origin`) and tells the agent
//! plainly that a verification code may have been mailed and to run `hgy signup` again and use
//! only the newest code.

use bba_cli::keystore::load_keystore;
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
        "timeout error must say a code may have been mailed: {err}"
    );
    assert!(
        combined.contains("hgy signup"),
        "timeout error must point to running `hgy signup` again: {err}"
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
