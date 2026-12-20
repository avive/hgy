//! Regression test for 0111-S1 H1: malformed proxy URLs containing literal `#` fragments,
//! `?` queries, non-root paths, backslashes, or schemeless `user:pass@host` credentials are
//! refused fail-closed (`INVALID_INPUT`, exit `2`, `proxy_url_invalid`) before opening any socket
//! and without echoing credentials, while valid bare `host:port` schemeless proxies still work.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn fragment_and_schemeless_credentials_proxy_urls_are_refused_without_connecting()
-> TestResult {
    let dir = proxy_temp_dir("h1-fragment-creds")?;
    let origin = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
    let good_proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: origin.addr(),
        required_auth: None,
    })
    .await?;

    // Listener posing as `wrong.test` to prove a `#`-truncated proxy URL never opens a TCP socket.
    let wrong_listener = TcpListener::bind("127.0.0.1:0").await?;
    let wrong_addr = wrong_listener.local_addr()?;
    let wrong_accepts = Arc::new(AtomicUsize::new(0));
    let wrong_accepts_task = Arc::clone(&wrong_accepts);
    let mut wrong_tasks = JoinSet::new();
    wrong_tasks.spawn(async move {
        while wrong_listener.accept().await.is_ok() {
            wrong_accepts_task.fetch_add(1, Ordering::SeqCst);
        }
    });

    let ca_str = origin.ca_pem_path().to_string_lossy().into_owned();
    let fallback_url = good_proxy.http_url();

    let fragment_redirect = format!("http://alice:topsecret@{wrong_addr}#suffix@proxy.test:3128");
    let fragment_in_pass = "http://alice:pass1234#fragtok9@proxy.test:3128".to_string();
    let schemeless_creds = format!("alice:topsecret@{wrong_addr}");
    let with_path = format!("http://{}/extra/path", good_proxy.addr());
    let with_query = format!("http://{}?q=1", good_proxy.addr());
    let with_backslash = format!("http://{}\\bad", good_proxy.addr());

    let cases: [(&str, &str, &[&str]); 6] = [
        (
            "HTTPS_PROXY",
            &fragment_redirect,
            &["alice", "topsecret", "suffix"],
        ),
        (
            "HTTPS_PROXY",
            &fragment_in_pass,
            &["alice", "pass1234", "fragtok9"],
        ),
        ("HTTPS_PROXY", &schemeless_creds, &["alice", "topsecret"]),
        ("HTTPS_PROXY", &with_path, &["/extra/path"]),
        ("HTTPS_PROXY", &with_query, &["?q=1"]),
        ("HTTPS_PROXY", &with_backslash, &["\\bad"]),
    ];

    for (var, val, forbidden_tokens) in cases {
        let out = run_hgy_clean(
            &dir,
            &[
                "--json",
                "--server",
                "https://hg.test",
                "version",
                "--check",
            ],
            &[
                (var, val),
                ("ALL_PROXY", &fallback_url),
                ("HGY_TLS_CA_FILE", &ca_str),
            ],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for malformed proxy `{val}`; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_s = String::from_utf8_lossy(&out.stdout);
        let stderr_s = String::from_utf8_lossy(&out.stderr);
        let parsed: Value = serde_json::from_str(stderr_s.trim())?;
        assert_eq!(parsed["code"].as_str(), Some("INVALID_INPUT"));
        assert_eq!(parsed["hint"].as_str(), Some("proxy_url_invalid"));
        let msg = parsed["message"].as_str().unwrap_or("");
        assert!(
            msg.contains(var),
            "error must name `{var}` for `{val}`: {msg}"
        );
        for tok in forbidden_tokens {
            assert!(
                !stdout_s.contains(tok) && !stderr_s.contains(tok),
                "malformed proxy secret/fragment `{tok}` must never leak in output: stdout={stdout_s} stderr={stderr_s}"
            );
        }
    }

    assert_eq!(
        wrong_accepts.load(Ordering::SeqCst),
        0,
        "wrong host listener must receive zero socket connections"
    );
    assert_eq!(
        good_proxy.connect_count(),
        0,
        "malformed HTTPS_PROXY must never connect or fall back to ALL_PROXY"
    );

    // Valid bare `host:port` schemeless proxy continues to tunnel cleanly.
    let bare_host_port = good_proxy.addr().to_string();
    let ok_out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", &bare_host_port),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        ok_out.status.success(),
        "bare host:port schemeless proxy should work: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(good_proxy.connect_count(), 1);

    wrong_tasks.abort_all();
    while wrong_tasks.join_next().await.is_some() {}
    good_proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
