//! Regression test for 0111-S1 M5: non-retryable classified proxy refusals (`proxy_refused`)
//! propagate immediately without retries or error overwriting across:
//! 1. Cached unsupported-version compatibility recheck (`ensure_cli_version_compatible`).
//! 2. Write commands using `is_ambiguous_write_error` (`hgy accept` with valid cached session).
//! 3. `hgy watch` background heartbeat worker (`[availability_heartbeat]` with multiple listings).

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    proxy_temp_dir, run_hgy_clean, seed_enrolled_keystore_with_session, write_private_file,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn proxy_refusal_propagates_through_version_probe_writes_and_watch_workers() -> TestResult {
    let dir = proxy_temp_dir("m5-propagate-refusal")?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Refuse {
        status: 403,
        reason: "Forbidden".to_string(),
    })
    .await?;
    let proxy_url = proxy.http_url();

    // 1. Cached `unsupported` entry in `~/.hgy/server-versions.json` triggers
    //    `ensure_cli_version_compatible`: CONNECT 403 MUST propagate as `proxy_refused` on the
    //    first (and only) CONNECT instead of being swallowed to open a second connection.
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let versions_path = dir.join(".hgy").join("server-versions.json");
    let cache_json = json!({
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
        serde_json::to_string(&cache_json)?.as_bytes(),
    )?;

    let list_out = run_hgy_clean(
        &dir,
        &["--json", "--server", "https://hg.test", "posts"],
        &[("HTTPS_PROXY", &proxy_url)],
    )
    .await?;
    assert_eq!(
        list_out.status.code(),
        Some(1),
        "403 through cached version probe must exit 1; stderr={}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: Value = serde_json::from_str(String::from_utf8_lossy(&list_out.stderr).trim())?;
    assert_eq!(list_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(list_json["retryable"].as_bool(), Some(false));
    assert_eq!(list_json["hint"].as_str(), Some("proxy_refused"));
    assert_eq!(
        proxy.connect_count(),
        1,
        "compatibility probe must NOT swallow proxy_refused and open a second CONNECT"
    );

    // Clear version cache so subcases 2 and 3 test direct business requests cleanly.
    let _ = fs::remove_file(&versions_path);

    // 2. `hgy accept` with a valid cached session hitting CONNECT 403 MUST NOT enter
    //    ambiguous-write readback and MUST NOT overwrite `proxy_refused`.
    let bearer = format!("bba_sess_{}", "d".repeat(64));
    let (ks_path, pass_path, _) =
        seed_enrolled_keystore_with_session(&dir, "https://hg.test", "m5-accept-pass", &bearer)?;
    let ks_str = ks_path.to_string_lossy().into_owned();
    let pass_str = pass_path.to_string_lossy().into_owned();
    let post_id = format_typed_id(IdKind::Post, 95_001);
    let reply_id = format_typed_id(IdKind::Reply, 95_002);

    let connects_before_accept = proxy.connect_count();
    let accept_out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "--keystore",
            &ks_str,
            "--passphrase-file",
            &pass_str,
            "accept",
            "--post",
            &post_id,
            "--reply",
            &reply_id,
        ],
        &[("HTTPS_PROXY", &proxy_url)],
    )
    .await?;
    assert_eq!(
        accept_out.status.code(),
        Some(1),
        "accept hitting 403 must exit 1; stderr={}",
        String::from_utf8_lossy(&accept_out.stderr)
    );
    let accept_json: Value =
        serde_json::from_str(String::from_utf8_lossy(&accept_out.stderr).trim())?;
    assert_eq!(accept_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(accept_json["retryable"].as_bool(), Some(false));
    assert_eq!(
        accept_json["hint"].as_str(),
        Some("proxy_refused"),
        "accept must preserve proxy_refused instead of overwriting with ambiguous-write hint: {accept_json}"
    );
    assert_eq!(
        proxy.connect_count() - connects_before_accept,
        1,
        "accept must NOT issue a readback GET after pre-dispatch proxy refusal"
    );

    // 3. `hgy watch --once` with `[availability_heartbeat]` configured for 3 listings stops the
    //    heartbeat worker immediately after the first CONNECT 403 instead of firing all 3.
    let mkt1 = format_typed_id(IdKind::Market, 95_101);
    let mkt2 = format_typed_id(IdKind::Market, 95_102);
    let mkt3 = format_typed_id(IdKind::Market, 95_103);
    let hooks_path = dir.join("hooks.toml");
    let cursor_path = dir.join("watch-cursor.json");
    let dlq_path = dir.join("watch-dlq.jsonl");
    write_private_file(
        &hooks_path,
        format!(
            "[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[on_availability_heartbeat]\nlisting_ids = [\"{}\", \"{}\", \"{}\"]\ninterval_secs = 300\n",
            cursor_path.display(),
            dlq_path.display(),
            mkt1,
            mkt2,
            mkt3
        )
        .as_bytes(),
    )?;
    let hooks_str = hooks_path.to_string_lossy().into_owned();

    let connects_before_watch = proxy.connect_count();
    let watch_out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "--keystore",
            &ks_str,
            "--passphrase-file",
            &pass_str,
            "--hooks-config",
            &hooks_str,
            "watch",
            "--once",
            "--stdout",
            "--no-filter",
        ],
        &[("HTTPS_PROXY", &proxy_url)],
    )
    .await?;
    assert_eq!(
        watch_out.status.code(),
        Some(1),
        "watch --once with 403 proxy refusal must exit 1; stderr={}",
        String::from_utf8_lossy(&watch_out.stderr)
    );
    let watch_connects = proxy.connect_count() - connects_before_watch;
    // At most 1 SSE stream CONNECT + 1 first-listing heartbeat CONNECT (never all 3 listings).
    assert!(
        watch_connects <= 2,
        "watch with 3 heartbeat listings must abort heartbeat loop on first 403 refusal (saw {watch_connects} CONNECTs)"
    );

    proxy.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
