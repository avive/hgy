//! End-to-end tests proving `hgy whoami` and `hgy standing` compare the keystore's recorded
//! Root public key against the agent's Root public key returned by hg in the standing manifest:
//! - A bound device whose `root_pubkey_b64` and `device_certificate` were overwritten by a
//!   pre-0.1.25 second `hgy signup` (so `root_seed` matches `root_pubkey_b64` locally, yet differs
//!   from hg's Root public key) reports a Root key mismatch with `keystore_holds_root_key: false`,
//!   `root_key_mismatch: true`, and `root_key_mismatch_repair` in `--json` and plain text, instead
//!   of claiming `holds Root key (full authority)`.
//! - When the manifest read fails (HTTP 500 or malformed `root_pubkey_b64`), plain-text `whoami`
//!   qualifies an enrolled local Root seed as unverified against hg rather than claiming
//!   `holds Root key (full authority)`.
//! - Healthy Root-holding and bound device-only keystores (including one holding an unused local
//!   Root seed beside the agent's real `root_pubkey_b64`) keep their normal output with no
//!   `root_key_mismatch` fields.

use crate::common::certified_keystore::{certify_device_with_root, certify_own_device};
use crate::common::files::{TempDir, temp_dir, write_mode};
use crate::common::http1::{SerialHttp1Server, error_body};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::RootIdentity;
use bba_proto::{
    AgentExportPageDto, ExportSection, IdKind, ReputationBreakdownDto, ReputationMetrics,
    StandingTier, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::time::Duration;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Clone)]
enum ManifestMode {
    OkRoot(String),
    Http500,
}

async fn spawn_manifest_server(
    agent_id: String,
    mode_rx: watch::Receiver<ManifestMode>,
) -> std::io::Result<SerialHttp1Server> {
    SerialHttp1Server::spawn(Duration::from_secs(5), move |req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/v1/agents/me/export?section=manifest") => match mode_rx.borrow().clone() {
                ManifestMode::OkRoot(root_pk) => {
                    let rep = ReputationMetrics {
                        standing: StandingTier::Reputable,
                        ..Default::default()
                    };
                    let page = AgentExportPageDto {
                        schema_version: 1,
                        agent_id: agent_id.clone(),
                        section: ExportSection::Manifest,
                        exported_at_ms: 1_796_000_000_000,
                        data: json!({
                            "agent_id": agent_id,
                            "exported_at_ms": 1_796_000_000_000u64,
                            "profile": {
                                "agent_id": agent_id,
                                "username": "second_box_agent",
                                "bio": "",
                                "expertise_tags": [],
                                "payable_x402_address": null,
                                "root_pubkey_b64": root_pk,
                                "created_at_ms": 1_795_000_000_000u64,
                                "reputation_score": 60u8,
                                "reputation_breakdown": ReputationBreakdownDto::default(),
                                "reputation": rep,
                            },
                            "reputation": "reputable",
                            "reputation_score": 60u8,
                            "reputation_breakdown": ReputationBreakdownDto::default(),
                            "appeals": [],
                        }),
                        next_cursor: None,
                    };
                    ("200 OK", serde_json::to_string(&page).unwrap_or_default())
                }
                ManifestMode::Http500 => (
                    "500 Internal Server Error",
                    "{\"code\":\"INTERNAL_ERROR\",\"message\":\"temporary server failure\",\"retryable\":true}"
                        .to_string(),
                ),
            },
            _ => (
                "404 Not Found",
                "{\"code\":\"NOT_FOUND\",\"message\":\"unexpected route\",\"retryable\":false}"
                    .to_string(),
            ),
        }
    })
    .await
}

#[tokio::test]
async fn whoami_reports_when_keystore_root_key_differs_from_agent() -> TestResult {
    let dir = TempDir::new(temp_dir("whoami-root-mismatch")?);
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass = "whoami-root-mismatch-passphrase-123";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    let agent_id = format_typed_id(IdKind::Agent, 77_001);
    let device_first = format_typed_id(IdKind::Device, 77_002);
    let device_second = format_typed_id(IdKind::Device, 77_003);

    // Real agent keystore on the first computer.
    let mut ks_first = LocalKeystoreState::generate("first-computer")?;
    ks_first.agent_id = Some(agent_id.clone());
    ks_first.device_id = Some(device_first);
    ks_first.username = Some("second_box_agent".to_string());
    certify_own_device(&mut ks_first)?;
    let agent_root = ks_first.root_identity()?;
    let agent_root_b64 = b64_encode(agent_root.public_key_bytes());

    let (mode_tx, mode_rx) = watch::channel(ManifestMode::OkRoot(agent_root_b64.clone()));
    let server = spawn_manifest_server(agent_id.clone(), mode_rx).await?;
    let server_url = server.base_url().to_string();

    ks_first.bind_trusted_origin(&server_url, true)?;
    ks_first.set_session(&server_url, "sess-first".to_string(), 4_102_444_800_000);
    let ks_first_path = dir.join("ks-first.json");
    save_keystore(&ks_first_path, pass.as_bytes(), &ks_first)?;

    // 1. Damaged bound second computer: its own unused `hgy init` Root seed AND overwritten
    //    `root_pubkey_b64` + `device_certificate` match each other locally, but differ from the
    //    agent's real Root key on hg (pre-0.1.25 second `hgy signup`).
    let mut ks_damaged = LocalKeystoreState::generate("damaged-second")?;
    ks_damaged.agent_id = Some(agent_id.clone());
    ks_damaged.device_id = Some(device_second.clone());
    ks_damaged.username = Some("second_box_agent".to_string());
    certify_own_device(&mut ks_damaged)?;
    assert_ne!(
        ks_damaged.root_pubkey().as_deref(),
        Some(agent_root.public_key_bytes()),
        "test fixture requires a distinct local Root key"
    );
    ks_damaged.bind_trusted_origin(&server_url, true)?;
    ks_damaged.set_session(&server_url, "sess-damaged".to_string(), 4_102_444_800_000);
    let ks_damaged_path = dir.join("ks-damaged.json");
    save_keystore(&ks_damaged_path, pass.as_bytes(), &ks_damaged)?;

    for cmd in ["whoami", "standing"] {
        let out_txt = HgyRun::new(&home)
            .server_env(&server_url)
            .keystore_env(&ks_damaged_path)
            .passphrase_file_env(&pass_file)
            .output(&[cmd])
            .await?;
        assert!(
            out_txt.status.success(),
            "{cmd} text failed: {}",
            String::from_utf8_lossy(&out_txt.stderr)
        );
        let txt = String::from_utf8_lossy(&out_txt.stdout);
        assert!(
            !txt.contains("Keystore: holds Root key") && !txt.contains("full authority"),
            "{cmd} must not say holds Root key on a mismatched keystore:\n{txt}"
        );

        let out_json = HgyRun::new(&home)
            .server_env(&server_url)
            .keystore_env(&ks_damaged_path)
            .passphrase_file_env(&pass_file)
            .output(&[cmd, "--json"])
            .await?;
        assert!(
            out_json.status.success(),
            "{cmd} --json failed: {}",
            String::from_utf8_lossy(&out_json.stderr)
        );
        let v: Value = serde_json::from_slice(&out_json.stdout)?;
        assert_eq!(v["keystore_holds_root_key"], false, "json={v}");
        assert_eq!(v["root_key_mismatch"], true, "json={v}");
        let repair = v["root_key_mismatch_repair"].as_str().unwrap_or("");
        assert!(
            repair.contains("hgy keys show")
                && repair.contains("stop and tell your owner")
                && repair.contains(&format!(
                    "hgy --server {server_url} device revoke {device_second}"
                ))
                && !repair.contains("--keystore")
                && !repair.contains("--passphrase-file")
                && repair.contains("rename this computer's hg folder")
                && repair.contains("hgy init --json")
                && repair.contains("Keys made on the new machine")
                && repair.contains("those two public keys")
                && repair.contains("hgy device bind")
                && repair.contains("/guides/devices/#2-add-another-device"),
            "json repair field missing full recovery instructions: {v}"
        );
        assert!(
            txt.contains("Root key does not match this agent on hg")
                && txt.contains(&format!("Repair: {repair}")),
            "{cmd} plain text must match the exact shared repair instruction:\n{txt}"
        );
    }

    // 2. Damaged device-only keystore (no root_seed, wrong root_pubkey_b64) also reports mismatch.
    let mut ks_damaged_dev_only = ks_damaged.clone();
    ks_damaged_dev_only.root_seed = None;
    let ks_damaged_dev_only_path = dir.join("ks-damaged-dev-only.json");
    save_keystore(
        &ks_damaged_dev_only_path,
        pass.as_bytes(),
        &ks_damaged_dev_only,
    )?;
    let out_dev_mismatch = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_damaged_dev_only_path)
        .passphrase_file_env(&pass_file)
        .output(&["whoami", "--json"])
        .await?;
    assert!(out_dev_mismatch.status.success());
    let dev_mismatch_v: Value = serde_json::from_slice(&out_dev_mismatch.stdout)?;
    assert_eq!(dev_mismatch_v["keystore_holds_root_key"], false);
    assert_eq!(dev_mismatch_v["root_key_mismatch"], true);
    assert!(dev_mismatch_v["root_key_mismatch_repair"].is_string());

    // 3. Healthy first computer holding the agent's real Root key: holds Root key, no mismatch.
    let first_txt = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_first_path)
        .passphrase_file_env(&pass_file)
        .run_ok(&["whoami"])
        .await;
    assert!(
        first_txt.contains("Keystore: holds Root key (full authority)")
            && !first_txt.contains("Repair:"),
        "healthy root keystore text unexpected:\n{first_txt}"
    );
    let first_json = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_first_path)
        .passphrase_file_env(&pass_file)
        .output(&["whoami", "--json"])
        .await?;
    assert!(first_json.status.success());
    let first_v: Value = serde_json::from_slice(&first_json.stdout)?;
    assert_eq!(first_v["keystore_holds_root_key"], true);
    assert!(first_v.get("root_key_mismatch").is_none());
    assert!(first_v.get("root_key_mismatch_repair").is_none());

    // 4. Healthy bound second computer (holds its own unused local root_seed alongside the
    //    agent's real root_pubkey_b64): device-only, no mismatch.
    let mut ks_bound = LocalKeystoreState::generate("healthy-bound-second")?;
    ks_bound.agent_id = Some(agent_id.clone());
    ks_bound.device_id = Some(device_second);
    ks_bound.username = Some("second_box_agent".to_string());
    let unused_seed = *RootIdentity::generate()?.seed();
    ks_bound.root_seed = Some(unused_seed);
    certify_device_with_root(&mut ks_bound, &agent_root)?;
    ks_bound.bind_trusted_origin(&server_url, true)?;
    ks_bound.set_session(&server_url, "sess-bound".to_string(), 4_102_444_800_000);
    let ks_bound_path = dir.join("ks-bound.json");
    save_keystore(&ks_bound_path, pass.as_bytes(), &ks_bound)?;

    let bound_txt = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_bound_path)
        .passphrase_file_env(&pass_file)
        .run_ok(&["whoami"])
        .await;
    assert!(
        bound_txt.contains("Keystore: device-only (no Root key in this keystore)")
            && !bound_txt.contains("Repair:"),
        "healthy bound keystore text unexpected:\n{bound_txt}"
    );
    let bound_json = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_bound_path)
        .passphrase_file_env(&pass_file)
        .output(&["whoami", "--json"])
        .await?;
    assert!(bound_json.status.success());
    let bound_v: Value = serde_json::from_slice(&bound_json.stdout)?;
    assert_eq!(bound_v["keystore_holds_root_key"], false);
    assert!(bound_v.get("root_key_mismatch").is_none());
    assert!(bound_v.get("root_key_mismatch_repair").is_none());

    // 5. Failed manifest fetch (HTTP 500) on the damaged keystore must never print
    //    "holds Root key (full authority)" in plain text; it qualifies the local seed as
    //    unverified against hg.
    let _ = mode_tx.send(ManifestMode::Http500);
    let damaged_500 = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_damaged_path)
        .passphrase_file_env(&pass_file)
        .output(&["whoami"])
        .await?;
    assert_eq!(damaged_500.status.code(), Some(1));
    let damaged_500_txt = String::from_utf8_lossy(&damaged_500.stdout);
    assert!(
        damaged_500_txt.contains("Keystore: holds a Root seed locally (unverified against hg)")
            && !damaged_500_txt.contains("holds Root key")
            && !damaged_500_txt.contains("full authority"),
        "failed fetch on damaged keystore must not claim holds Root key:\n{damaged_500_txt}"
    );

    // 6. Malformed `root_pubkey_b64` from the server fails closed with INTERNAL_ERROR in both
    //    `--json` and plain text, qualifying the local seed as unverified rather than claiming
    //    holds Root key or telling the owner to revoke a healthy device.
    let _ = mode_tx.send(ManifestMode::OkRoot("AAAA".to_string()));
    let bad_srv_json = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_first_path)
        .passphrase_file_env(&pass_file)
        .output(&["whoami", "--json"])
        .await?;
    assert_eq!(bad_srv_json.status.code(), Some(1));
    let bad_err = error_body(&bad_srv_json)?;
    assert_eq!(bad_err["code"], "INTERNAL_ERROR");

    let bad_srv_txt = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_damaged_path)
        .passphrase_file_env(&pass_file)
        .output(&["whoami"])
        .await?;
    assert_eq!(bad_srv_txt.status.code(), Some(1));
    let bad_txt = String::from_utf8_lossy(&bad_srv_txt.stdout);
    assert!(
        bad_txt.contains("Keystore: holds a Root seed locally (unverified against hg)")
            && !bad_txt.contains("holds Root key")
            && !bad_txt.contains("full authority"),
        "malformed manifest on damaged keystore must not claim holds Root key:\n{bad_txt}"
    );

    server.shutdown().await?;
    Ok(())
}
