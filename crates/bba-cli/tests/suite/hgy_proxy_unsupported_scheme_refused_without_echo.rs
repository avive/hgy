//! H1 test 13: non-`http://` proxy schemes (`socks5://`, `https://`, etc.) are refused before
//! opening any socket with `INVALID_INPUT`, exit `2`, hint `proxy_scheme_unsupported`, naming the
//! variable and never echoing its value.

use crate::common::https_test_server::{proxy_temp_dir, run_hgy_clean};
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn unsupported_proxy_schemes_are_refused_without_connecting_or_echoing_value() -> TestResult {
    let dir = proxy_temp_dir("bad-scheme")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            accepted_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let socks_val = format!("socks5://secret_socks_u:secret_socks_p@127.0.0.1:{port}");
    let https_val = format!("https://secret_tls_u:secret_tls_p@127.0.0.1:{port}");
    let port_str = port.to_string();

    for (var, val, forbidden) in [
        (
            "ALL_PROXY",
            socks_val.as_str(),
            &[
                "socks5",
                "secret_socks_u",
                "secret_socks_p",
                port_str.as_str(),
            ][..],
        ),
        (
            "HTTPS_PROXY",
            https_val.as_str(),
            &["secret_tls_u", "secret_tls_p", port_str.as_str()][..],
        ),
    ] {
        let out = run_hgy_clean(
            &dir,
            &[
                "--server",
                "https://hg.test",
                "--json",
                "version",
                "--check",
            ],
            &[(var, val)],
        )
        .await?;
        assert_eq!(out.status.code(), Some(2), "{var}: expected exit 2");
        assert!(out.stdout.is_empty());

        let stderr = String::from_utf8_lossy(&out.stderr);
        let err: Value = serde_json::from_str(stderr.lines().last().unwrap_or_default())?;
        assert_eq!(err["code"], "INVALID_INPUT");
        assert_eq!(err["retryable"], false);
        assert_eq!(err["hint"], "proxy_scheme_unsupported");

        let msg = err["message"].as_str().unwrap_or_default();
        assert!(msg.contains(var), "error must name {var}: {msg}");
        for needle in forbidden {
            assert!(
                !stderr.contains(needle),
                "{var} error must never echo `{needle}`: {stderr}"
            );
        }
    }

    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "unsupported proxy scheme must open zero TCP connections"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
