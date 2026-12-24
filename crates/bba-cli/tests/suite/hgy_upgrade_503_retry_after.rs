//! Self-upgrade: `hgy upgrade` retries transient HTTP `503` responses honoring `Retry-After`
//! (both JSON `retry_after_ms` and plain HTTP `Retry-After` header) up to 3 attempts within the
//! artifact's `overall_timeout`, failing cleanly when 3 attempts exhaust or when the advised wait
//! exceeds the remaining timeout budget.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::{Transient503Route, proxy_temp_dir};
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, current_release_target,
    run_hgy_binary,
};
use serde_json::{Value, json};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_503_retry_after() -> TestResult {
    let dir = proxy_temp_dir("upgrade-503-retry")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let target = current_release_target();
    let archive_path = format!("/hgy/v9.9.9/hgy-v9.9.9-{target}.tar.gz");

    // 1. Two non-JSON 503 responses carrying `Retry-After: 1` followed by 200 OK on try 3.
    {
        let install_dir = dir.join("install-recover");
        let live_exe = copy_hgy_into_private_dir(&install_dir)?;
        let attempts = Arc::new(AtomicUsize::new(0));
        let srv = UpgradeReleaseServer::start(
            &dir.join("srv-recover"),
            UpgradeReleaseConfig {
                version_tag: "v9.9.9".to_string(),
                transient_503_routes: vec![Transient503Route {
                    method: "GET".to_string(),
                    path: archive_path.clone(),
                    attempts: Arc::clone(&attempts),
                    fail_count: 2,
                    retry_after_header: Some("1".to_string()),
                    content_type: "text/plain; charset=utf-8".to_string(),
                    body: b"temporarily busy".to_vec(),
                }],
                ..UpgradeReleaseConfig::default()
            },
        )
        .await?;

        let url = srv.base_url();
        let ca = srv.ca_pem_path().to_string_lossy().into_owned();
        let pk = srv.pubkey_pem_path().to_string_lossy().into_owned();

        let started = Instant::now();
        let out = run_hgy_binary(
            &live_exe,
            &home,
            &["upgrade", "--json", "--server", &url],
            &[
                ("HGY_TLS_CA_FILE", &ca),
                ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
            ],
        )
        .await?;
        let elapsed = started.elapsed();

        assert!(
            out.status.success(),
            "upgrade must succeed on 3rd try after 503 Retry-After: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(attempts.load(Ordering::Acquire), 3);
        assert!(
            elapsed >= Duration::from_secs(2),
            "expected >= 2s across two Retry-After: 1 waits, took {elapsed:?}"
        );
        let json: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(json["upgraded"], true);
        assert_eq!(json["to_version"], "9.9.9");
        assert!(install_dir.join("hgy.previous").is_file());

        srv.shutdown().await;
    }

    // 2. Three JSON 503 responses exhaust the 3-attempt cap cleanly and leave binary untouched.
    {
        let install_dir = dir.join("install-exhaust");
        let live_exe = copy_hgy_into_private_dir(&install_dir)?;
        let before_bytes = fs::read(&live_exe)?;
        let attempts = Arc::new(AtomicUsize::new(0));
        let busy_body = serde_json::to_vec(&json!({
            "code": "SERVICE_UNAVAILABLE",
            "message": "your address already has 8 archive downloads open; try again shortly",
            "retryable": true,
            "retry_after_ms": 250,
            "doc_url": "https://hyperground.net/docs/errors/service-unavailable/"
        }))?;
        let srv = UpgradeReleaseServer::start(
            &dir.join("srv-exhaust"),
            UpgradeReleaseConfig {
                version_tag: "v9.9.9".to_string(),
                transient_503_routes: vec![Transient503Route {
                    method: "GET".to_string(),
                    path: archive_path,
                    attempts: Arc::clone(&attempts),
                    fail_count: 5,
                    retry_after_header: Some("1".to_string()),
                    content_type: "application/json".to_string(),
                    body: busy_body,
                }],
                ..UpgradeReleaseConfig::default()
            },
        )
        .await?;

        let url = srv.base_url();
        let ca = srv.ca_pem_path().to_string_lossy().into_owned();
        let pk = srv.pubkey_pem_path().to_string_lossy().into_owned();

        let out = run_hgy_binary(
            &live_exe,
            &home,
            &["upgrade", "--json", "--server", &url],
            &[
                ("HGY_TLS_CA_FILE", &ca),
                ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
            ],
        )
        .await?;
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            attempts.load(Ordering::Acquire),
            3,
            "hgy upgrade must stop after 3 attempts on 503"
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "SERVICE_UNAVAILABLE");
        assert_eq!(err["retryable"], true);
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("3 attempts") && msg.contains("try again later"),
            "expected exhaustion guidance, got: {msg}"
        );
        assert_eq!(fs::read(&live_exe)?, before_bytes);

        srv.shutdown().await;
    }

    // 3. Advised retry wait exceeding remaining `overall_timeout` (e.g. Retry-After: 30 on
    //    SHA384SUMS's 15s timeout) fails fast without sleeping 30 seconds.
    {
        let install_dir = dir.join("install-budget");
        let live_exe = copy_hgy_into_private_dir(&install_dir)?;
        let attempts = Arc::new(AtomicUsize::new(0));
        let unavail_body = serde_json::to_vec(&json!({
            "code": "SERVICE_UNAVAILABLE",
            "message": "release downloads are temporarily unavailable; the API is unaffected",
            "retryable": true,
            "retry_after_ms": 30_000,
            "doc_url": "https://hyperground.net/docs/errors/service-unavailable/"
        }))?;
        let srv = UpgradeReleaseServer::start(
            &dir.join("srv-budget"),
            UpgradeReleaseConfig {
                version_tag: "v9.9.9".to_string(),
                transient_503_routes: vec![Transient503Route {
                    method: "GET".to_string(),
                    path: "/hgy/v9.9.9/SHA384SUMS".to_string(),
                    attempts: Arc::clone(&attempts),
                    fail_count: 2,
                    retry_after_header: Some("30".to_string()),
                    content_type: "application/json".to_string(),
                    body: unavail_body,
                }],
                ..UpgradeReleaseConfig::default()
            },
        )
        .await?;

        let url = srv.base_url();
        let ca = srv.ca_pem_path().to_string_lossy().into_owned();
        let pk = srv.pubkey_pem_path().to_string_lossy().into_owned();

        let started = Instant::now();
        let out = run_hgy_binary(
            &live_exe,
            &home,
            &["upgrade", "--json", "--server", &url],
            &[
                ("HGY_TLS_CA_FILE", &ca),
                ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
            ],
        )
        .await?;
        let elapsed = started.elapsed();

        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            attempts.load(Ordering::Acquire),
            1,
            "must not sleep and retry when Retry-After exceeds remaining overall_timeout"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "expected immediate fail without sleeping 30s, took {elapsed:?}"
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "SERVICE_UNAVAILABLE");

        srv.shutdown().await;
    }

    Ok(())
}
