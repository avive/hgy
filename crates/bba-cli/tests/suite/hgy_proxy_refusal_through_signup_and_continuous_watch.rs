//! Codex #21: shared typed network error classification across HTTP, signup, and continuous
//! `hgy watch`:
//! 1. `hgy signup` preserves `hint: "proxy_refused"` and `retryable: false` instead of replacing
//!    the hint with the generic signup retry hint.
//! 2. Continuous `hgy watch` (without `--once`) exits immediately on a non-retryable proxy
//!    refusal both on startup and during mid-stream SSE reconnect instead of looping forever.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, format_sealed_inbox_sse_event, proxy_temp_dir,
    run_hgy_clean, seed_enrolled_keystore_with_session, seed_unenrolled_keystore,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::Value;
use std::fs;
use std::time::Duration;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn proxy_refusal_is_preserved_in_signup_and_stops_continuous_watch() -> TestResult {
    let dir = proxy_temp_dir("signup-and-watch-refusal")?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Refuse {
        status: 403,
        reason: "Forbidden".to_string(),
    })
    .await?;
    let proxy_url = proxy.http_url();

    // 1. `hgy signup` keeps `proxy_refused` and `retryable: false`.
    let signup_dir = dir.join("signup");
    fs::create_dir_all(&signup_dir)?;
    let (signup_ks, signup_pass) = seed_unenrolled_keystore(&signup_dir, "signup-proxy-pass")?;
    let signup_out = run_hgy_clean(
        &signup_dir,
        &[
            "--server",
            "https://hg.test",
            "--keystore",
            signup_ks.to_str().ok_or("non-utf8 ks")?,
            "--passphrase-file",
            signup_pass.to_str().ok_or("non-utf8 pass")?,
            "--non-interactive",
            "--json",
            "signup",
            "--email",
            "refused@example.com",
            "--username",
            "signup_refused_proxy",
        ],
        &[("HTTPS_PROXY", &proxy_url)],
    )
    .await?;
    assert_eq!(signup_out.status.code(), Some(1));
    let signup_stderr = String::from_utf8_lossy(&signup_out.stderr);
    let signup_err: Value = serde_json::from_str(signup_stderr.lines().last().unwrap_or_default())?;
    assert_eq!(signup_err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(signup_err["retryable"], false);
    assert_eq!(
        signup_err["hint"], "proxy_refused",
        "signup must preserve proxy_refused hint instead of overwriting it: {signup_stderr}"
    );
    assert_eq!(proxy.connect_count(), 1);

    // 2. Continuous `hgy watch` (WITHOUT `--once`) fails immediately on initial proxy refusal.
    let watch_dir = dir.join("watch-initial");
    fs::create_dir_all(&watch_dir)?;
    let (watch_ks, watch_pass, _ks) = seed_enrolled_keystore_with_session(
        &watch_dir,
        "https://hg.test",
        "watch-refused-pass",
        &format!("bba_sess_{}", "r".repeat(64)),
    )?;
    let watch_out = tokio::time::timeout(
        Duration::from_secs(5),
        run_hgy_clean(
            &watch_dir,
            &[
                "--server",
                "https://hg.test",
                "--keystore",
                watch_ks.to_str().ok_or("non-utf8 watch ks")?,
                "--passphrase-file",
                watch_pass.to_str().ok_or("non-utf8 watch pass")?,
                "--non-interactive",
                "--json",
                "watch",
                "--no-filter",
                "--stdout",
                "--lane",
                "admin",
            ],
            &[("HTTPS_PROXY", &proxy_url)],
        ),
    )
    .await
    .map_err(
        |_| "continuous `hgy watch` looped instead of exiting on non-retryable proxy refusal",
    )??;

    assert_eq!(watch_out.status.code(), Some(1));
    let watch_stderr = String::from_utf8_lossy(&watch_out.stderr);
    let watch_err: Value = serde_json::from_str(watch_stderr.lines().last().unwrap_or_default())?;
    assert_eq!(watch_err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(watch_err["retryable"], false);
    assert_eq!(
        watch_err["hint"], "proxy_refused",
        "continuous watch must report proxy_refused: {watch_stderr}"
    );
    assert_eq!(
        proxy.connect_count(),
        3,
        "continuous watch must stop after 1 refused CONNECT (1 signup + 1 own device list + 1 watch)"
    );
    proxy.shutdown().await;

    // 3. Continuous `hgy watch` (WITHOUT `--once`) that connects once (receiving an SSE event)
    //    and then hits a `403` proxy refusal on SSE reconnect stops immediately instead of looping.
    let reconnect_dir = dir.join("watch-reconnect");
    fs::create_dir_all(&reconnect_dir)?;
    let bearer = format!("bba_sess_{}", "t".repeat(64));
    let (rc_ks, rc_pass, rc_state) = seed_enrolled_keystore_with_session(
        &reconnect_dir,
        "https://hg.test",
        "watch-reconnect-pass",
        &bearer,
    )?;
    let evt_id = format_typed_id(IdKind::Event, 99_202);
    let sse_frame =
        format_sealed_inbox_sse_event(&rc_state, &evt_id, "admin", "before-reconnect-refusal")?;
    let server = HttpsTestServer::start(
        &reconnect_dir,
        HttpsTestServerConfig {
            expected_bearer: Some(bearer),
            sse_body: sse_frame,
            ..HttpsTestServerConfig::default()
        },
    )
    .await?;
    // Allow startup calls (the own device list, `ensure_key_packages_best_effort`,
    // `prune_item_keys_slot`, first SSE stream) to connect (our double closes each HTTP/1.1
    // connection, so `watch --no-filter` opens 4 connections before the SSE stream ends and triggers
    // the reconnect loop on the 5th).
    let flip_proxy = ConnectProxyDouble::start(ProxyBehavior::TunnelThenRefuse {
        forward_to: server.addr(),
        allow_connects: 4,
        status: 403,
        reason: "Forbidden".to_string(),
    })
    .await?;
    let flip_url = flip_proxy.http_url();
    let ca_str = server
        .ca_pem_path()
        .to_str()
        .ok_or("non-utf8 ca path")?
        .to_string();

    let rc_out = tokio::time::timeout(
        Duration::from_secs(6),
        run_hgy_clean(
            &reconnect_dir,
            &[
                "--server",
                "https://hg.test",
                "--keystore",
                rc_ks.to_str().ok_or("non-utf8 rc ks")?,
                "--passphrase-file",
                rc_pass.to_str().ok_or("non-utf8 rc pass")?,
                "--non-interactive",
                "--json",
                "watch",
                "--no-filter",
                "--stdout",
                "--lane",
                "admin",
            ],
            &[("HTTPS_PROXY", &flip_url), ("HGY_TLS_CA_FILE", &ca_str)],
        ),
    )
    .await
    .map_err(|_| "continuous `hgy watch` looped forever on SSE reconnect 403 refusal")??;

    assert_eq!(rc_out.status.code(), Some(1));
    let rc_stdout = String::from_utf8_lossy(&rc_out.stdout);
    let rc_stderr = String::from_utf8_lossy(&rc_out.stderr);
    assert!(
        rc_stdout.contains("before-reconnect-refusal"),
        "watch must have streamed the first SSE event before reconnect refusal: {rc_stdout}"
    );
    let rc_err: Value = serde_json::from_str(rc_stderr.lines().last().unwrap_or_default())?;
    assert_eq!(rc_err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(rc_err["retryable"], false);
    assert_eq!(rc_err["hint"], "proxy_refused");
    assert_eq!(
        flip_proxy.connect_count(),
        5,
        "continuous watch must exit after the single refused reconnect CONNECT"
    );

    flip_proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
