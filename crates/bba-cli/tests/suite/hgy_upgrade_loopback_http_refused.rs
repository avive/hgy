//! Self-upgrade: discovery (`GET /v1`) and release artifact downloads must refuse plaintext
//! `http://` origins — including loopback `127.0.0.1`, `localhost`, and `[::1]` — with
//! `INVALID_INPUT` (exit `2`) before establishing any network connection.

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{copy_hgy_into_private_dir, run_hgy_binary};
use bba_cli::client::BbaHttpClient;
use bba_proto::ErrorCode;
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_loopback_http_refused() -> TestResult {
    let dir = proxy_temp_dir("upgrade-loopback-http")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let live_exe = copy_hgy_into_private_dir(&install_dir)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_counter = Arc::clone(&accept_count);
    let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();

    #[allow(
        clippy::disallowed_methods,
        reason = "bounded test-only TCP accept counter verifying zero loopback HTTP connections"
    )]
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut cancel_rx => break,
                res = listener.accept() => {
                    if let Ok((_stream, _)) = res {
                        accept_counter.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }
    });

    let http_ip = format!("http://127.0.0.1:{port}");
    let http_localhost = format!("http://localhost:{port}");
    let http_ipv6 = format!("http://[::1]:{port}");

    for (server_url, extra_args) in [
        (&http_ip, vec!["upgrade", "--json", "--server", &http_ip]),
        (
            &http_ip,
            vec![
                "upgrade",
                "--version",
                "v9.9.9",
                "--json",
                "--server",
                &http_ip,
            ],
        ),
        (
            &http_localhost,
            vec!["upgrade", "--json", "--server", &http_localhost],
        ),
        (
            &http_ipv6,
            vec!["upgrade", "--json", "--server", &http_ipv6],
        ),
    ] {
        let out = run_hgy_binary(&live_exe, &home, &extra_args, &[]).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "loopback http `{server_url}` must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "INVALID_INPUT", "url={server_url}");
    }

    // Direct client-library release methods must also refuse loopback `http://` before any I/O.
    let client = BbaHttpClient::new(&http_ip);
    let disc_err = client
        .get_release_version_latest()
        .await
        .expect_err("get_release_version_latest must refuse loopback http://");
    assert_eq!(disc_err.body.code, ErrorCode::InvalidInput);

    let dl_err = client
        .get_release_bytes_bounded(
            "/hgy/v9.9.9/SHA384SUMS",
            "text/plain",
            Duration::from_secs(5),
            None,
            1024,
        )
        .await
        .expect_err("get_release_bytes_bounded must refuse loopback http://");
    assert_eq!(dl_err.body.code, ErrorCode::InvalidInput);

    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        0,
        "loopback HTTP listener must receive zero connections"
    );

    let _ = cancel_tx.send(());
    let _ = accept_task.await;
    Ok(())
}
