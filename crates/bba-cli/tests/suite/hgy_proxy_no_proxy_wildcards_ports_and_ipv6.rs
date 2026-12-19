//! Regression test for 0111-S1 M1: `NO_PROXY` handles global `*` wildcards for IPv4/IPv6
//! literals, port-qualified domain and IP entries (`hg.test:443` matches `https://hg.test`, while
//! `hg.test:8443` does not), bracketed IPv6 literals (`[2001:db8::1]` and `[2001:db8::1]:443`),
//! and retains domain/CIDR exclusions.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use bba_cli::client::proxy_connect::{ProxyBypassReason, ProxyConfig, ProxyResolution};
use http::Uri;
use std::ffi::OsString;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn config_with(https_proxy: &str, no_proxy: &str) -> ProxyConfig {
    ProxyConfig::from_env_reader(|name| match name {
        "HTTPS_PROXY" => Some(OsString::from(https_proxy)),
        "NO_PROXY" => Some(OsString::from(no_proxy)),
        _ => None,
    })
}

#[tokio::test]
async fn no_proxy_handles_ip_wildcards_port_qualified_entries_and_bracketed_ipv6() -> TestResult {
    let proxy = "http://127.0.0.1:3128";

    // 1. Global wildcard `*` bypasses IPv4, IPv6, and domain destinations alike.
    let cfg_star = config_with(proxy, "*");
    for dst in [
        "https://192.0.2.1/v1",
        "https://[2001:db8::1]/v1",
        "https://hg.test/v1",
    ] {
        assert_eq!(
            cfg_star.resolve_for_uri(&dst.parse::<Uri>()?),
            ProxyResolution::Direct {
                reason: ProxyBypassReason::NoProxyMatch
            },
            "NO_PROXY=* must bypass `{dst}`"
        );
    }

    // 2. Port-qualified domain exclusion (`hg.test:443`): matches default HTTPS port 443 and
    //    subdomains on port 443, rejects port 8443 and non-boundary suffix `evilhg.test`.
    let cfg_port_443 = config_with(proxy, "hg.test:443");
    for bypassed in [
        "https://hg.test/v1",
        "https://hg.test:443/v1",
        "https://sub.hg.test/v1",
    ] {
        assert_eq!(
            cfg_port_443.resolve_for_uri(&bypassed.parse::<Uri>()?),
            ProxyResolution::Direct {
                reason: ProxyBypassReason::NoProxyMatch
            },
            "NO_PROXY=hg.test:443 must bypass `{bypassed}`"
        );
    }
    for proxied in ["https://hg.test:8443/v1", "https://evilhg.test/v1"] {
        assert!(
            matches!(
                cfg_port_443.resolve_for_uri(&proxied.parse::<Uri>()?),
                ProxyResolution::UseProxy {
                    env_var: "HTTPS_PROXY",
                    ..
                }
            ),
            "NO_PROXY=hg.test:443 must NOT bypass `{proxied}`"
        );
    }

    // 3. Port-qualified IPv4 and bracketed IPv6 exclusions.
    let cfg_ips = config_with(
        proxy,
        "192.0.2.10:443, [2001:db8::1], [2001:db8::2]:8443, 198.51.100.0/24",
    );
    for bypassed in [
        "https://192.0.2.10/v1",
        "https://[2001:db8::1]/v1",
        "https://[2001:db8::1]:8443/v1",
        "https://[2001:db8::2]:8443/v1",
        "https://198.51.100.42/v1",
    ] {
        assert_eq!(
            cfg_ips.resolve_for_uri(&bypassed.parse::<Uri>()?),
            ProxyResolution::Direct {
                reason: ProxyBypassReason::NoProxyMatch
            },
            "expected bypass for `{bypassed}`"
        );
    }
    for proxied in [
        "https://192.0.2.10:8443/v1",
        "https://[2001:db8::2]/v1",
        "https://203.0.113.9/v1",
    ] {
        assert!(
            matches!(
                cfg_ips.resolve_for_uri(&proxied.parse::<Uri>()?),
                ProxyResolution::UseProxy {
                    env_var: "HTTPS_PROXY",
                    ..
                }
            ),
            "expected proxy for `{proxied}`"
        );
    }

    // 4. Live CLI E2E contrast: `NO_PROXY=hg.test:443` bypasses the proxy (0 CONNECTs), while
    //    `NO_PROXY=hg.test:8443` still tunnels `https://hg.test` (effective port 443) through it.
    let dir = proxy_temp_dir("m1-no-proxy-ports")?;
    let origin = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
    let proxy_double = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: origin.addr(),
        required_auth: None,
    })
    .await?;
    let proxy_url = proxy_double.http_url();
    let ca_str = origin.ca_pem_path().to_string_lossy().into_owned();

    let bypassed_out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", &proxy_url),
            ("NO_PROXY", "hg.test:443"),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        !bypassed_out.status.success(),
        "direct lookup of unresolvable hg.test should fail without proxy"
    );
    assert_eq!(
        proxy_double.connect_count(),
        0,
        "NO_PROXY=hg.test:443 must bypass the proxy for https://hg.test"
    );

    let proxied_out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", &proxy_url),
            ("NO_PROXY", "hg.test:8443"),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        proxied_out.status.success(),
        "NO_PROXY=hg.test:8443 must still proxy https://hg.test: {}",
        String::from_utf8_lossy(&proxied_out.stderr)
    );
    assert_eq!(proxy_double.connect_count(), 1);

    proxy_double.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
