//! Doc 17 Slice 2 / H3 C13 addition: both `hgy version --check` AND the version-skew /
//! accountless probes run by normal commands use the full 15-second single overall request
//! deadline instead of capping at 3 seconds, so slow TLS-intercepting proxies (~5 s per leg)
//! succeed cleanly without timeouts or spurious skew warnings.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean, write_private_file,
};
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use serde_json::{Value, json};
use std::fs;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn slow_5s_intercepting_proxy_succeeds_for_version_check_and_normal_command_with_probe()
-> TestResult {
    let dir = proxy_temp_dir("h5-slow-5s-budget")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let upstream_ca = fs::read(origin.ca_pem_path())?;

    let mut cfg = InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca);
    cfg.connect_delay = Some(Duration::from_secs(5));
    let proxy = InterceptingProxyDouble::start(&dir.join("proxy"), cfg).await?;
    let proxy_url = proxy.http_url();
    let egress_ca = proxy.ca_pem_path().to_string_lossy().into_owned();

    // 1. `hgy version --check` through a 5-second slow TLS-intercepting proxy succeeds cleanly.
    let started = Instant::now();
    let out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[("HTTPS_PROXY", &proxy_url), ("HGY_TLS_CA_FILE", &egress_ca)],
    )
    .await?;
    let elapsed = started.elapsed();

    assert!(
        out.status.success(),
        "version --check through 5s intercepting proxy must succeed (took {elapsed:?}); stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed >= Duration::from_secs(4),
        "expected slow proxy delay to actually elapse (~5s), took {elapsed:?}"
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["server"]["status"].as_str(), Some("current"));
    assert_eq!(proxy.connect_count(), 1);
    assert_eq!(origin.request_count(), 1);

    // 2. Normal command (`hgy posts --json`) with a stale cached `unsupported` entry in
    //    `~/.hgy/server-versions.json` triggers `ensure_cli_version_compatible`'s live `GET /v1`
    //    recheck AND then fetches `GET /v1/posts` over the same pooled connection: both must
    //    succeed through the 5-second slow proxy with zero timeout and zero skew warning.
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let versions_path = dir.join(".hgy").join("server-versions.json");
    let stale_cache = json!({
        "schema_version": 1,
        "entries": {
            "https://hg.test": {
                "server_version": "99.0.0",
                "hgy_latest": "99.0.0",
                "hgy_min_compatible": "99.0.0",
                "checked_at_ms": now_ms
            }
        }
    });
    write_private_file(
        &versions_path,
        serde_json::to_string(&stale_cache)?.as_bytes(),
    )?;

    let started_cmd = Instant::now();
    let posts_out = run_hgy_clean(
        &dir,
        &["--json", "--server", "https://hg.test", "posts"],
        &[("HTTPS_PROXY", &proxy_url), ("HGY_TLS_CA_FILE", &egress_ca)],
    )
    .await?;
    let elapsed_cmd = started_cmd.elapsed();
    assert!(
        posts_out.status.success(),
        "normal command with cached-skew probe through 5s proxy must succeed (took {elapsed_cmd:?}); stderr={}",
        String::from_utf8_lossy(&posts_out.stderr)
    );
    assert!(
        elapsed_cmd >= Duration::from_secs(4),
        "expected slow proxy delay on normal command (~5s), took {elapsed_cmd:?}"
    );
    let posts_stderr = String::from_utf8_lossy(&posts_out.stderr);
    assert!(
        posts_stderr.trim().is_empty(),
        "slow 5s proxy must not emit spurious version-skew warning on stderr: {posts_stderr}"
    );
    let posts_json: Value = serde_json::from_slice(&posts_out.stdout)?;
    assert_eq!(posts_json["items"], json!([]));
    // Re-read cache to confirm the live `GET /v1` probe actually succeeded (rather than timing out
    // at 3s and falling open with status `unknown`) and refreshed `server-versions.json` to current.
    let refreshed_cache: Value = serde_json::from_str(&fs::read_to_string(&versions_path)?)?;
    assert_ne!(
        refreshed_cache["entries"]["https://hg.test"]["hgy_min_compatible"].as_str(),
        Some("99.0.0"),
        "version-skew recheck probe must have succeeded and refreshed cache: {refreshed_cache}"
    );

    proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
