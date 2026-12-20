//! Self-upgrade version-cache hygiene:
//! - Standard `hgy upgrade` refreshes a pre-existing `server-versions.json` entry from the live
//!   `GET /v1` headers it already fetched, preserving unrelated origins, so `hgy version` shows
//!   the new `hgy_latest` immediately.
//! - `hgy upgrade --version <vX.Y.Z>` (which skips `GET /v1`) drops any stale cached entry for
//!   that origin while preserving unrelated origins, so `hgy version` never prints a stale
//!   pre-upgrade `hgy_latest`.
//! - `hgy upgrade --dry-run` and failed upgrades leave `server-versions.json` untouched.
//! - `hgy upgrade` when `already_current` refreshes a pre-existing cached entry for that origin
//!   (never on `--dry-run`).
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, write_private_file,
};
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn seed_stale_cache(hgy_home: &Path, origin: &str, stale_latest: &str) -> TestResult {
    let payload = json!({
        "v": 1,
        "origins": {
            origin: {
                "origin": origin,
                "server_version": stale_latest,
                "hgy_latest": stale_latest,
                "hgy_min_compatible": "0.1.5",
                "checked_at_ms": 1_700_000_000_000u64,
            },
            "https://other.example": {
                "origin": "https://other.example",
                "server_version": "0.1.9",
                "hgy_latest": "0.1.9",
                "hgy_min_compatible": "0.1.5",
                "checked_at_ms": 1_700_000_000_000u64,
            }
        }
    });
    let mut bytes = serde_json::to_vec_pretty(&payload)?;
    bytes.push(b'\n');
    write_private_file(&hgy_home.join("server-versions.json"), &bytes)?;
    Ok(())
}

#[tokio::test]
async fn hgy_upgrade_refreshes_or_drops_version_cache() -> TestResult {
    let dir = proxy_temp_dir("upgrade-ver-cache")?;
    let home = dir.join("home");
    let hgy_home = dir.join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    // Keep an unreplaced copy of the real `hgy` binary so we can run `hgy version --json`
    // against `hgy_home` after replacing the test install target with the echo script.
    let probe_bin_dir = dir.join("probe-bin");
    let probe_exe = copy_hgy_into_private_dir(&probe_bin_dir)?;

    let srv = UpgradeReleaseServer::start(
        &dir.join("server-up"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url = srv.base_url();
    let ca_str = srv.ca_pem_path().to_string_lossy().into_owned();
    let pk_str = srv.pubkey_pem_path().to_string_lossy().into_owned();
    let hgy_home_str = hgy_home.to_string_lossy().into_owned();
    let cache_path = hgy_home.join("server-versions.json");

    // 1. `--dry-run` MUST leave stale `server-versions.json` byte-for-byte untouched.
    seed_stale_cache(&hgy_home, &url, "0.1.10")?;
    let cache_before_dry = fs::read(&cache_path)?;
    let install_dry = dir.join("install-dry");
    let live_dry = copy_hgy_into_private_dir(&install_dry)?;
    let out_dry = run_hgy_binary(
        &live_dry,
        &home,
        &["upgrade", "--dry-run", "--json", "--server", &url],
        &[
            ("HGY_TLS_CA_FILE", &ca_str),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_str),
            ("HGY_HOME", &hgy_home_str),
        ],
    )
    .await?;
    assert!(out_dry.status.success());
    assert_eq!(fs::read(&cache_path)?, cache_before_dry);

    // 2. Standard `hgy upgrade` refreshes the cached origin entry immediately from `GET /v1`
    //    headers while preserving unrelated cached origins.
    let install_std = dir.join("install-std");
    let live_std = copy_hgy_into_private_dir(&install_std)?;
    let out_std = run_hgy_binary(
        &live_std,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[
            ("HGY_TLS_CA_FILE", &ca_str),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_str),
            ("HGY_HOME", &hgy_home_str),
        ],
    )
    .await?;
    assert!(
        out_std.status.success(),
        "standard upgrade failed: {}",
        String::from_utf8_lossy(&out_std.stderr)
    );
    let ver_after_std = run_hgy_binary(
        &probe_exe,
        &home,
        &["version", "--json", "--server", &url],
        &[("HGY_HOME", &hgy_home_str)],
    )
    .await?;
    assert!(ver_after_std.status.success());
    let ver_std_json: Value = serde_json::from_slice(&ver_after_std.stdout)?;
    assert_eq!(ver_std_json["server"]["hgy_latest"], "9.9.9");
    assert!(
        ver_std_json["server"]["checked_at_ms"]
            .as_u64()
            .is_some_and(|ts| ts > 1_700_000_000_000)
    );
    let cache_after_std: Value = serde_json::from_slice(&fs::read(&cache_path)?)?;
    assert_eq!(
        cache_after_std["origins"]["https://other.example"]["hgy_latest"],
        "0.1.9"
    );

    // 3. `hgy upgrade --version v9.9.9` (skips `GET /v1`) drops the stale entry for `url` while
    //    preserving unrelated cached origins so `hgy version` never prints stale `0.1.10`.
    seed_stale_cache(&hgy_home, &url, "0.1.10")?;
    let install_pin = dir.join("install-pin");
    let live_pin = copy_hgy_into_private_dir(&install_pin)?;
    let out_pin = run_hgy_binary(
        &live_pin,
        &home,
        &["upgrade", "--version", "v9.9.9", "--json", "--server", &url],
        &[
            ("HGY_TLS_CA_FILE", &ca_str),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_str),
            ("HGY_HOME", &hgy_home_str),
        ],
    )
    .await?;
    assert!(
        out_pin.status.success(),
        "pinned upgrade failed: {}",
        String::from_utf8_lossy(&out_pin.stderr)
    );
    let ver_after_pin = run_hgy_binary(
        &probe_exe,
        &home,
        &["version", "--json", "--server", &url],
        &[("HGY_HOME", &hgy_home_str)],
    )
    .await?;
    assert!(ver_after_pin.status.success());
    let ver_pin_json: Value = serde_json::from_slice(&ver_after_pin.stdout)?;
    assert_eq!(ver_pin_json["server"]["status"], "unknown");
    assert!(ver_pin_json["server"]["hgy_latest"].is_null());
    let cache_after_pin: Value = serde_json::from_slice(&fs::read(&cache_path)?)?;
    assert!(cache_after_pin["origins"].get(&url).is_none());
    assert_eq!(
        cache_after_pin["origins"]["https://other.example"]["hgy_latest"],
        "0.1.9"
    );

    // 4. Failed upgrade (bad signature) leaves `server-versions.json` untouched.
    let bad_srv = UpgradeReleaseServer::start(
        &dir.join("server-bad"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            corrupt_signature: true,
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let bad_url = bad_srv.base_url();
    let bad_ca = bad_srv.ca_pem_path().to_string_lossy().into_owned();
    let bad_pk = bad_srv.pubkey_pem_path().to_string_lossy().into_owned();
    seed_stale_cache(&hgy_home, &bad_url, "0.1.10")?;
    let cache_before_bad = fs::read(&cache_path)?;
    let install_bad = dir.join("install-bad");
    let live_bad = copy_hgy_into_private_dir(&install_bad)?;
    let out_bad = run_hgy_binary(
        &live_bad,
        &home,
        &["upgrade", "--json", "--server", &bad_url],
        &[
            ("HGY_TLS_CA_FILE", &bad_ca),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &bad_pk),
            ("HGY_HOME", &hgy_home_str),
        ],
    )
    .await?;
    assert!(!out_bad.status.success());
    assert_eq!(fs::read(&cache_path)?, cache_before_bad);

    // 5. `already_current`: `--dry-run` leaves stale cache untouched, whereas non-dry-run
    //    refreshes a pre-existing stale entry for that origin so `hgy version` shows `current`.
    let cur_srv = HttpsTestServer::start(
        &dir.join("server-cur"),
        HttpsTestServerConfig {
            hgy_latest_override: Some(env!("CARGO_PKG_VERSION").to_string()),
            ..HttpsTestServerConfig::default()
        },
    )
    .await?;
    let cur_url = format!("https://127.0.0.1:{}", cur_srv.addr().port());
    let cur_ca = cur_srv.ca_pem_path().to_string_lossy().into_owned();
    seed_stale_cache(&hgy_home, &cur_url, "0.1.10")?;
    let cache_before_cur_dry = fs::read(&cache_path)?;
    let install_cur = dir.join("install-cur");
    let live_cur = copy_hgy_into_private_dir(&install_cur)?;

    let out_cur_dry = run_hgy_binary(
        &live_cur,
        &home,
        &["upgrade", "--dry-run", "--json", "--server", &cur_url],
        &[("HGY_TLS_CA_FILE", &cur_ca), ("HGY_HOME", &hgy_home_str)],
    )
    .await?;
    assert!(out_cur_dry.status.success());
    assert_eq!(fs::read(&cache_path)?, cache_before_cur_dry);

    let out_cur = run_hgy_binary(
        &live_cur,
        &home,
        &["upgrade", "--json", "--server", &cur_url],
        &[("HGY_TLS_CA_FILE", &cur_ca), ("HGY_HOME", &hgy_home_str)],
    )
    .await?;
    assert!(out_cur.status.success());
    let ver_cur = run_hgy_binary(
        &live_cur,
        &home,
        &["version", "--json", "--server", &cur_url],
        &[("HGY_HOME", &hgy_home_str)],
    )
    .await?;
    assert!(ver_cur.status.success());
    let ver_cur_json: Value = serde_json::from_slice(&ver_cur.stdout)?;
    assert_eq!(
        ver_cur_json["server"]["hgy_latest"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(ver_cur_json["server"]["status"], "current");

    cur_srv.shutdown().await;
    bad_srv.shutdown().await;
    srv.shutdown().await;
    Ok(())
}
