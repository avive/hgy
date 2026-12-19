//! H1 test 4 + Codex #16: lowercase `all_proxy=http://user:pass@…` alone (Muse) sends exact
//! `Proxy-Authorization: Basic` on `CONNECT` (for both plain and percent-encoded credentials),
//! and neither `Proxy-Authorization` nor any credential string ever reaches the origin server.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use bba_proto::b64_encode;
use serde_json::Value;
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn lowercase_all_proxy_sends_basic_auth_and_never_forwards_credentials_to_origin()
-> TestResult {
    let dir = proxy_temp_dir("lower-all-auth")?;
    let mut server = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
    let ca_str = server
        .ca_pem_path()
        .to_str()
        .ok_or("non-utf8 ca path")?
        .to_string();

    // Case 1: plain credentials in lowercase `all_proxy`.
    let plain_expected = format!("Basic {}", b64_encode(b"muse_agent:s3cr3t_tok"));
    let mut proxy_plain = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: server.addr(),
        required_auth: Some(plain_expected.clone()),
    })
    .await?;
    let proxy_plain_url = proxy_plain.http_url_with_creds("muse_agent", "s3cr3t_tok");
    let out1 = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "version",
            "--check",
            "--json",
        ],
        &[
            ("all_proxy", &proxy_plain_url),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        out1.status.success(),
        "plain-auth all_proxy failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let json1: Value = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(json1["server"]["status"], "current");

    let connects1 = proxy_plain.drain_connects();
    assert_eq!(connects1.len(), 1);
    assert_eq!(
        connects1[0].proxy_authorization.as_deref(),
        Some(plain_expected.as_str())
    );
    assert!(connects1[0].saw_tls_client_hello);
    proxy_plain.shutdown().await;

    // Case 2: percent-encoded credentials (`@`, `:`, `/`) in lowercase `all_proxy`.
    let encoded_expected = format!("Basic {}", b64_encode(b"muse@corp:p:ss/word"));
    let mut proxy_enc = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: server.addr(),
        required_auth: Some(encoded_expected.clone()),
    })
    .await?;
    let proxy_enc_url = proxy_enc.http_url_with_creds("muse%40corp", "p%3Ass%2Fword");
    let out2 = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "version",
            "--check",
            "--json",
        ],
        &[("all_proxy", &proxy_enc_url), ("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert!(
        out2.status.success(),
        "encoded-auth all_proxy failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let connects2 = proxy_enc.drain_connects();
    assert_eq!(connects2.len(), 1);
    assert_eq!(
        connects2[0].proxy_authorization.as_deref(),
        Some(encoded_expected.as_str())
    );
    assert!(connects2[0].saw_tls_client_hello);
    proxy_enc.shutdown().await;

    // Verify ZERO proxy credentials or `Proxy-Authorization` headers reached the origin.
    let origin_reqs = server.drain_requests();
    assert_eq!(origin_reqs.len(), 2);
    let forbidden = [
        "muse_agent",
        "s3cr3t_tok",
        "muse@corp",
        "muse%40corp",
        "p:ss/word",
        "p%3Ass%2Fword",
        plain_expected.as_str(),
        encoded_expected.as_str(),
    ];
    for req in &origin_reqs {
        assert!(
            req.header("proxy-authorization").is_none(),
            "Proxy-Authorization must never reach origin: {req:?}"
        );
        for needle in forbidden {
            assert!(
                !req.target.contains(needle),
                "origin target leaked credential `{needle}`: {req:?}"
            );
            for (k, v) in &req.headers {
                assert!(
                    !k.contains(needle) && !v.contains(needle),
                    "origin header leaked credential `{needle}`: {k}: {v}"
                );
            }
        }
    }

    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
