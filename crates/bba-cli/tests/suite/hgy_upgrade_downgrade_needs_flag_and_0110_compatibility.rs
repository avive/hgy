//! Self-upgrade: downgrading without `--allow-downgrade` fails with `downgrade_needs_flag`
//! (exit `2`), downgrading `< 0.1.11` with `HGY_HOME` set fails with
//! `downgrade_incompatible_state` (exit `2`), `--allow-downgrade` replaces when `HGY_HOME` is
//! unset, and real `0.1.10` binary bidirectional state compatibility holds under production KDF.

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{copy_hgy_into_private_dir, run_hgy_binary};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn older_target_version() -> (&'static str, &'static str) {
    if env!("CARGO_PKG_VERSION") == "0.1.10" {
        ("v0.1.9", "0.1.9")
    } else {
        ("v0.1.10", "0.1.10")
    }
}

#[tokio::test]
async fn hgy_upgrade_downgrade_needs_flag_and_incompatible_hgy_home() -> TestResult {
    let dir = proxy_temp_dir("upgrade-downgrade-flags")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    let hgy_home = dir.join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    // An existing `HGY_HOME` must be owner-only (`0700`), or `hgy` refuses it with
    // `hgy_home_unsafe_permissions` before the downgrade check runs; `create_dir_all`
    // follows the umask, so set the mode explicitly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }
    let live_exe = copy_hgy_into_private_dir(&install_dir)?;
    let (older_tag, _older_semver) = older_target_version();

    // 1. Downgrade without --allow-downgrade fails closed with downgrade_needs_flag.
    let out_no_flag = run_hgy_binary(
        &live_exe,
        &home,
        &[
            "upgrade",
            "--version",
            older_tag,
            "--json",
            "--server",
            "https://127.0.0.1:9",
        ],
        &[],
    )
    .await?;
    assert_eq!(out_no_flag.status.code(), Some(2));
    let err1: Value = serde_json::from_slice(&out_no_flag.stderr)?;
    assert_eq!(err1["code"], "INVALID_INPUT");
    assert_eq!(err1["hint"], "downgrade_needs_flag");

    // 2. Downgrade < 0.1.11 with HGY_HOME set refuses with downgrade_incompatible_state.
    let hgy_home_str = hgy_home.to_string_lossy().into_owned();
    let out_hgy_home = run_hgy_binary(
        &live_exe,
        &home,
        &[
            "upgrade",
            "--version",
            older_tag,
            "--allow-downgrade",
            "--json",
            "--server",
            "https://127.0.0.1:9",
        ],
        &[("HGY_HOME", &hgy_home_str)],
    )
    .await?;
    assert_eq!(out_hgy_home.status.code(), Some(2));
    let err2: Value = serde_json::from_slice(&out_hgy_home.stderr)?;
    assert_eq!(err2["code"], "INVALID_INPUT");
    assert_eq!(err2["hint"], "downgrade_incompatible_state");
    assert!(
        err2["message"]
            .as_str()
            .is_some_and(|m| m.contains("HGY_HOME")),
        "expected message explaining HGY_HOME incompatibility: {err2}"
    );
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn hgy_upgrade_allow_downgrade_succeeds_without_hgy_home() -> TestResult {
    use crate::common::upgrade_release_server::{UpgradeReleaseConfig, UpgradeReleaseServer};

    let dir = proxy_temp_dir("upgrade-downgrade-ok")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let live_exe = copy_hgy_into_private_dir(&install_dir)?;
    let (older_tag, older_semver) = older_target_version();

    let srv = UpgradeReleaseServer::start(
        &dir.join("server"),
        UpgradeReleaseConfig {
            version_tag: older_tag.to_string(),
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
        &[
            "upgrade",
            "--version",
            older_tag,
            "--allow-downgrade",
            "--json",
            "--server",
            &url,
        ],
        &[
            ("HGY_TLS_CA_FILE", &ca),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
        ],
    )
    .await?;
    assert!(
        out.status.success(),
        "allowed downgrade failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["to_version"], older_semver);
    assert_eq!(json["upgraded"], true);

    let post_ver = run_hgy_binary(&live_exe, &home, &["version", "--json"], &[]).await?;
    assert!(post_ver.status.success());
    let ver_json: Value = serde_json::from_slice(&post_ver.stdout)?;
    assert_eq!(ver_json["cli_version"], older_semver);

    srv.shutdown().await;
    Ok(())
}

/// Real `0.1.10` binary bidirectional production-KDF (`64 MiB` Argon2id) compatibility check: runs
/// exclusively in default (`!test-doubles`) builds because `test-doubles` uses fast debug KDF.
#[cfg(not(feature = "test-doubles"))]
#[tokio::test]
async fn hgy_upgrade_0110_binary_production_state_roundtrip() -> TestResult {
    use crate::common::upgrade_release_server::current_release_target;
    use flate2::read::GzDecoder;
    use std::io::Read as _;
    use std::path::PathBuf;

    let dir = proxy_temp_dir("upgrade-0110-prod")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    }

    let bin_0110: Option<PathBuf> =
        if let Some(p) = std::env::var_os("HGY_TEST_V0110_BIN").map(PathBuf::from) {
            p.is_file().then_some(p)
        } else if let Some(passwd_home) = bba_cli::hooks_config::os_passwd_home_dir() {
            let target = current_release_target();
            let tarball = passwd_home
                .join(".local/state/hg-releases/v0.1.10/dist/release-v0.1.10")
                .join(format!("hgy-v0.1.10-{target}.tar.gz"));
            if tarball.is_file() {
                let gz_file = fs::File::open(&tarball)?;
                let mut archive = tar::Archive::new(GzDecoder::new(gz_file));
                let expected_member = format!("hgy-v0.1.10-{target}/hgy");
                let extracted = dir.join("hgy-0.1.10");
                let mut found = false;
                for entry_res in archive.entries()? {
                    let mut entry = entry_res?;
                    if entry.path()?.to_string_lossy() == expected_member {
                        let mut bytes = Vec::new();
                        entry.read_to_end(&mut bytes)?;
                        fs::write(&extracted, &bytes)?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt as _;
                            fs::set_permissions(&extracted, fs::Permissions::from_mode(0o755))?;
                        }
                        found = true;
                        break;
                    }
                }
                found.then_some(extracted)
            } else {
                None
            }
        } else {
            None
        };

    let Some(real_0110) = bin_0110 else {
        eprintln!(
            "skipping live 0.1.10 binary compatibility round-trip (neither HGY_TEST_V0110_BIN nor ~/.local/state/hg-releases/v0.1.10 tarball found)"
        );
        return Ok(());
    };

    let ver_0110 = run_hgy_binary(&real_0110, &home, &["version", "--json"], &[]).await?;
    assert!(ver_0110.status.success());
    let ver_json: Value = serde_json::from_slice(&ver_0110.stdout)?;
    assert_eq!(ver_json["cli_version"], "0.1.10");

    let cur_hgy = copy_hgy_into_private_dir(&dir.join("cur-bin"))?;
    let state_dir = dir.join("state-0110");
    fs::create_dir_all(&state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass_file = state_dir.join("pass.txt");
    fs::write(&pass_file, b"prod-kdf-downgrade-passphrase-123\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&pass_file, fs::Permissions::from_mode(0o600))?;
    }
    let pf_str = pass_file.to_string_lossy().into_owned();

    // Forward -> Backward: current hgy creates keystore + MLS state, 0.1.10 reads keystore cleanly.
    let ks_cur = state_dir.join("ks-cur.json");
    let ks_cur_str = ks_cur.to_string_lossy().into_owned();
    let init_cur = run_hgy_binary(
        &cur_hgy,
        &home,
        &[
            "--keystore",
            &ks_cur_str,
            "--passphrase-file",
            &pf_str,
            "init",
            "--json",
        ],
        &[],
    )
    .await?;
    assert!(init_cur.status.success());

    let info_0110 = run_hgy_binary(
        &real_0110,
        &home,
        &[
            "--keystore",
            &ks_cur_str,
            "--passphrase-file",
            &pf_str,
            "trust-origin",
            "--server",
            "https://hyperground.net",
            "--json",
        ],
        &[],
    )
    .await?;
    assert!(
        info_0110.status.success(),
        "0.1.10 must read current keystore: {}",
        String::from_utf8_lossy(&info_0110.stderr)
    );

    // Backward -> Forward: 0.1.10 creates keystore, current hgy reads it cleanly.
    let ks_0110 = state_dir.join("ks-0110.json");
    let ks_0110_str = ks_0110.to_string_lossy().into_owned();
    let init_0110 = run_hgy_binary(
        &real_0110,
        &home,
        &[
            "--keystore",
            &ks_0110_str,
            "--passphrase-file",
            &pf_str,
            "init",
            "--json",
        ],
        &[],
    )
    .await?;
    assert!(init_0110.status.success());

    let info_cur = run_hgy_binary(
        &cur_hgy,
        &home,
        &[
            "--keystore",
            &ks_0110_str,
            "--passphrase-file",
            &pf_str,
            "trust-origin",
            "--server",
            "https://hyperground.net",
            "--json",
        ],
        &[],
    )
    .await?;
    assert!(
        info_cur.status.success(),
        "current hgy must read 0.1.10 keystore: {}",
        String::from_utf8_lossy(&info_cur.stderr)
    );

    // Verify production-KDF explicit MLS state round-trip alongside 0.1.10 keystore.
    let pass = b"prod-kdf-downgrade-passphrase-123";
    let mut loaded_ks = bba_cli::keystore::load_keystore(&ks_0110, pass)?;
    loaded_ks.bind_trusted_origin("https://hyperground.net", true)?;
    loaded_ks.agent_id = Some(bba_proto::format_typed_id(bba_proto::IdKind::Agent, 77_001));
    crate::common::certified_keystore::certify_own_device(&mut loaded_ks)?;
    loaded_ks.device_id = Some(bba_proto::format_typed_id(
        bba_proto::IdKind::Device,
        88_002,
    ));
    bba_cli::keystore::save_keystore(&ks_0110, pass, &loaded_ks)?;

    let device_signer = loaded_ks.device_signer()?;
    let now_ms = 1_766_000_000_000u64;
    let mls_path = state_dir.join("mls-state.enc");
    let mls_lock = bba_cli::mls_state::acquire_mls_state_lock(&mls_path)?;
    let mut mls_loaded = bba_cli::mls_state::load_or_init_mls_state(
        &mls_path,
        pass,
        loaded_ks.agent_id.as_deref().unwrap_or(""),
        loaded_ks.device_id.as_deref().unwrap_or(""),
        "https://hyperground.net",
        &device_signer,
        now_ms,
        &mls_lock,
    )?;
    assert!(!mls_loaded.existed);
    bba_cli::mls_state::save_mls_state_locked(&mls_path, pass, &mut mls_loaded.state, &mls_lock)?;

    let reopened = bba_cli::mls_state::load_or_init_mls_state(
        &mls_path,
        pass,
        loaded_ks.agent_id.as_deref().unwrap_or(""),
        loaded_ks.device_id.as_deref().unwrap_or(""),
        "https://hyperground.net",
        &device_signer,
        now_ms,
        &mls_lock,
    )?;
    assert!(reopened.existed);
    drop(mls_lock);

    Ok(())
}
