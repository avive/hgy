//! H1 test 6 + Codex #25: `NO_PROXY` and lowercase `no_proxy` bypass the proxy and connect
//! directly with deterministic local resolution (zero real DNS).

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use bba_cli::client::{ProxyBypassReason, ProxyConfig, ProxyResolution};
use http::Uri;
use std::ffi::OsString;
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn no_proxy_and_lowercase_no_proxy_connect_direct_without_real_dns() -> TestResult {
    let dir = proxy_temp_dir("no-proxy")?;
    let server = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: server.addr(),
        required_auth: None,
    })
    .await?;

    let ca_str = server
        .ca_pem_path()
        .to_str()
        .ok_or("non-utf8 ca path")?
        .to_string();
    let proxy_url = proxy.http_url();
    // `0.0.0.0` is not in the loopback bypass set, so without `NO_PROXY` it uses the proxy, and
    // with `NO_PROXY=0.0.0.0` / `no_proxy=0.0.0.0` it connects directly to the local listener
    // with zero DNS lookup.
    let target_origin = format!("https://0.0.0.0:{}", server.addr().port());

    // Control check: without NO_PROXY, `0.0.0.0` goes through the proxy.
    let via_proxy = run_hgy_clean(
        &dir,
        &["--server", &target_origin, "version", "--check", "--json"],
        &[("HTTPS_PROXY", &proxy_url), ("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert!(
        via_proxy.status.success(),
        "control request through proxy failed: {}",
        String::from_utf8_lossy(&via_proxy.stderr)
    );
    assert_eq!(proxy.connect_count(), 1);
    assert_eq!(server.request_count(), 1);

    // Uppercase `NO_PROXY` bypasses the proxy and connects directly.
    let direct_upper = run_hgy_clean(
        &dir,
        &["--server", &target_origin, "version", "--check", "--json"],
        &[
            ("HTTPS_PROXY", &proxy_url),
            ("NO_PROXY", "0.0.0.0"),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        direct_upper.status.success(),
        "NO_PROXY direct request failed: {}",
        String::from_utf8_lossy(&direct_upper.stderr)
    );
    assert_eq!(proxy.connect_count(), 1, "NO_PROXY must not touch proxy");
    assert_eq!(server.request_count(), 2);

    // Lowercase `no_proxy` bypasses the proxy and connects directly.
    let direct_lower = run_hgy_clean(
        &dir,
        &["--server", &target_origin, "version", "--check", "--json"],
        &[
            ("HTTPS_PROXY", &proxy_url),
            ("no_proxy", "0.0.0.0"),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        direct_lower.status.success(),
        "no_proxy direct request failed: {}",
        String::from_utf8_lossy(&direct_lower.stderr)
    );
    assert_eq!(proxy.connect_count(), 1, "no_proxy must not touch proxy");
    assert_eq!(server.request_count(), 3);

    // Deterministic domain, suffix, wildcard, and CIDR `NO_PROXY` checks without real DNS.
    for (no_var, no_val, dst_uri) in [
        ("NO_PROXY", "hg.test", "https://hg.test/v1"),
        ("no_proxy", "hg.test", "https://hg.test/v1"),
        ("NO_PROXY", ".test", "https://api.hg.test/v1"),
        ("NO_PROXY", "10.0.0.0/8", "https://10.42.1.9/v1"),
        ("NO_PROXY", "*", "https://hyperground.net/v1"),
    ] {
        let cfg = ProxyConfig::from_env_reader(|k| match k {
            "HTTPS_PROXY" => Some(OsString::from(&proxy_url)),
            name if name == no_var => Some(OsString::from(no_val)),
            _ => None,
        });
        let uri: Uri = dst_uri.parse()?;
        assert_eq!(
            cfg.resolve_for_uri(&uri),
            ProxyResolution::Direct {
                reason: ProxyBypassReason::NoProxyMatch
            },
            "{no_var}={no_val} must bypass proxy for {dst_uri}"
        );
    }

    proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
