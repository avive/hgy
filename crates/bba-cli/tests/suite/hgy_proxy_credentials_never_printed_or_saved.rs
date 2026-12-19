//! H1 test 14: proxy credentials (`http://user:pass@…`) never appear in stderr, `--json`, the
//! `<keystore>.hgy-last-error.json` sidecar, or `hgy feedback --bug --last-error --dry-run`.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    proxy_temp_dir, run_hgy_clean, seed_enrolled_keystore_with_session,
};
use bba_cli::last_error::resolve_last_error_path;
use serde_json::Value;
use std::fs;
use tokio::net::TcpListener;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn proxy_credentials_never_appear_in_stderr_json_last_error_or_feedback_preview() -> TestResult
{
    let dir = proxy_temp_dir("creds-redacted")?;
    let user = "canary_u9x_proxy";
    let pass = "canary_p7z_secret";
    let (ks_path, pass_path, _ks) = seed_enrolled_keystore_with_session(
        &dir,
        "https://hg.test",
        "proxy-creds-ks-pass",
        &format!("bba_sess_{}", "c".repeat(64)),
    )?;
    let ks_str = ks_path.to_str().ok_or("non-utf8 ks path")?;
    let pass_str = pass_path.to_str().ok_or("non-utf8 pass path")?;

    // 1. Refused (403) through credentialed proxy (both plain stderr and --json).
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Refuse {
        status: 403,
        reason: "Forbidden".to_string(),
    })
    .await?;
    let cred_proxy_url = proxy.http_url_with_creds(user, pass);

    for extra_flag in [None, Some("--json")] {
        let mut args = vec![
            "--server",
            "https://hg.test",
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "--non-interactive",
        ];
        if let Some(f) = extra_flag {
            args.push(f);
        }
        args.push("posts");
        let out = run_hgy_clean(&dir, &args, &[("HTTPS_PROXY", &cred_proxy_url)]).await?;
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stderr.contains(user) && !stderr.contains(pass), "{stderr}");
        assert!(!stdout.contains(user) && !stdout.contains(pass), "{stdout}");
        let err: Value = serde_json::from_str(stderr.lines().last().unwrap_or_default())?;
        assert_eq!(err["code"], "SERVICE_UNAVAILABLE");
        assert_eq!(err["hint"], "proxy_refused");
    }

    // 2. Inspect `<keystore>.hgy-last-error.json` sidecar directly on disk.
    let sidecar_path = resolve_last_error_path(&ks_path);
    let sidecar_raw = fs::read_to_string(&sidecar_path)?;
    assert!(
        !sidecar_raw.contains(user) && !sidecar_raw.contains(pass),
        "last-error sidecar must never contain proxy credentials: {sidecar_raw}"
    );
    let sidecar_json: Value = serde_json::from_str(&sidecar_raw)?;
    assert_eq!(sidecar_json["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(sidecar_json["hint"], "proxy_refused");

    // 3. `hgy feedback --bug --last-error --dry-run` (plain and --json) includes the machine hint
    //    and never leaks credentials.
    for extra_flag in [None, Some("--json")] {
        let mut args = vec![
            "--server",
            "https://hg.test",
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "--non-interactive",
        ];
        if let Some(f) = extra_flag {
            args.push(f);
        }
        args.extend([
            "feedback",
            "--bug",
            "--title",
            "Proxy connect failure",
            "--body",
            "Hit proxy refusal during read.",
            "--last-error",
            "--dry-run",
        ]);
        let fb = run_hgy_clean(&dir, &args, &[("HTTPS_PROXY", &cred_proxy_url)]).await?;
        assert!(
            fb.status.success(),
            "feedback --dry-run failed: {}",
            String::from_utf8_lossy(&fb.stderr)
        );
        let stdout = String::from_utf8_lossy(&fb.stdout);
        let stderr = String::from_utf8_lossy(&fb.stderr);
        assert!(!stdout.contains(user) && !stdout.contains(pass), "{stdout}");
        assert!(!stderr.contains(user) && !stderr.contains(pass), "{stderr}");
        assert!(stdout.contains("SERVICE_UNAVAILABLE"), "{stdout}");
        assert!(stdout.contains("proxy_refused"), "{stdout}");
    }

    // 4. Unreachable dead port with credentials also never leaks user/pass.
    let dead = TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead.local_addr()?;
    drop(dead);
    let dead_cred_url = format!("http://{user}:{pass}@{dead_addr}");
    let out_dead = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "--json",
            "version",
            "--check",
        ],
        &[("ALL_PROXY", &dead_cred_url), ("HGY_CONNECT_RETRIES", "0")],
    )
    .await?;
    assert_eq!(out_dead.status.code(), Some(1));
    let dead_stderr = String::from_utf8_lossy(&out_dead.stderr);
    assert!(
        !dead_stderr.contains(user) && !dead_stderr.contains(pass),
        "unreachable proxy stderr leaked credentials: {dead_stderr}"
    );

    proxy.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
