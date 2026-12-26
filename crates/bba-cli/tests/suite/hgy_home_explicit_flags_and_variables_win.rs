//! Tests precedence order:
//! - `--keystore` beats `HGY_KEYSTORE` beats `HGY_HOME`
//! - `HGY_KEYSTORE` beats `HGY_HOME`
//! - `--mls-state` beats `HGY_MLS_STATE` beats sibling inside `HGY_HOME`

use bba_cli::keystore::default_keystore_path_with_hgy_home;
#[cfg(feature = "test-doubles")]
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::resolve_mls_state_path;
#[cfg(feature = "test-doubles")]
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
#[cfg(feature = "test-doubles")]
use bba_proto::{
    ApiErrorBody, CreateGroupDto, ErrorCode, GroupDto, IdKind, LivingDocEditPolicy, format_typed_id,
};
use std::ffi::OsStr;
#[cfg(feature = "test-doubles")]
use std::fs;
#[cfg(all(unix, feature = "test-doubles"))]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
#[cfg(feature = "test-doubles")]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(feature = "test-doubles")]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
#[cfg(feature = "test-doubles")]
use tokio::net::TcpListener;
#[cfg(feature = "test-doubles")]
use tokio::sync::oneshot;
#[cfg(feature = "test-doubles")]
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(feature = "test-doubles")]
struct TempDirGuard(PathBuf);

#[cfg(feature = "test-doubles")]
impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hgy-home-36-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self(fs::canonicalize(&dir)?))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(feature = "test-doubles")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "test-doubles")]
fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

#[cfg(feature = "test-doubles")]
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[test]
fn explicit_vars_and_flags_beat_hgy_home_in_deterministic_resolvers() -> TestResult {
    let hgy_home = OsStr::new("/var/lib/agent/hgy");
    let env_home = Path::new("/home/user");
    let pw_home = Path::new("/Users/user");

    assert_eq!(
        default_keystore_path_with_hgy_home(None, Some(hgy_home), Some(env_home), Some(pw_home))?,
        PathBuf::from("/var/lib/agent/hgy/keystore.json")
    );
    assert_eq!(
        default_keystore_path_with_hgy_home(
            Some(OsStr::new("/custom/ks.json")),
            Some(hgy_home),
            Some(env_home),
            Some(pw_home),
        )?,
        PathBuf::from("/custom/ks.json")
    );
    assert_eq!(
        resolve_mls_state_path(
            Some(Path::new("/flag/mls.enc")),
            Path::new("/var/lib/agent/hgy/keystore.json")
        ),
        PathBuf::from("/flag/mls.enc")
    );
    Ok(())
}

/// Subprocess E2E precedence test (`test-doubles` builds only because subprocess commands isolate
/// the OS passwd-home floor via `BBA_TEST_PASSWD_HOME`, which default production builds ignore).
#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn hgy_home_explicit_flags_and_variables_win_e2e() -> TestResult {
    let dir = TempDirGuard::new("precedence")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    let hgy_home = dir.path().join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass = "precedence-pass-36";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    // 1. `--keystore` wins over BOTH `HGY_KEYSTORE` AND `HGY_HOME`.
    let env_ks = dir.path().join("from-env-ks.json");
    let flag_ks = dir.path().join("from-flag-ks.json");
    let out_flag = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &env_ks)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "init",
            "--keystore",
            flag_ks.to_str().ok_or("utf8")?,
            "--label",
            "flag-wins",
        ])
        .output()
        .await?;
    assert!(
        out_flag.status.success(),
        "init with --keystore failed: {}",
        String::from_utf8_lossy(&out_flag.stderr)
    );
    assert!(flag_ks.is_file());
    assert!(!env_ks.exists());
    assert!(!hgy_home.join("keystore.json").exists());

    // 2. `HGY_KEYSTORE` wins over `HGY_HOME`.
    let out_env_ks = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &env_ks)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["init", "--label", "env-wins"])
        .output()
        .await?;
    assert!(out_env_ks.status.success());
    assert!(env_ks.is_file());
    assert!(!hgy_home.join("keystore.json").exists());

    // 3. `HGY_MLS_STATE` wins over `HGY_HOME`, while `--mls-state` wins over `HGY_MLS_STATE`.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");
    let agent_id = format_typed_id(IdKind::Agent, 36_001);
    let device_id = format_typed_id(IdKind::Device, 36_002);
    let group_id = format_typed_id(IdKind::Channel, 36_003);
    let now_ms = now_unix_ms();

    let mut ks = LocalKeystoreState::generate("mls-prec-dev")?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("hgy_36_agent".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "f".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&env_ks, pass.as_bytes(), &ks)?;

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let agt_srv = agent_id;
    let grp_srv = group_id;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut sock = tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut raw_buf = Vec::with_capacity(32 * 1024);
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = sock.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw_buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdr = String::from_utf8_lossy(&raw_buf[..pos]);
                    for line in hdr.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
                if let Some(h_end) = header_end
                    && raw_buf.len() >= h_end + content_len
                {
                    break;
                }
            }
            let Some(h_end) = header_end else {
                continue;
            };
            let req = String::from_utf8_lossy(&raw_buf[..h_end]);
            let body_slice = &raw_buf[h_end..raw_buf.len().min(h_end + content_len)];
            let mut parts = req.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
            let (status, resp_body) = if method == "POST" && path == "/v1/groups" {
                let _unused: Option<CreateGroupDto> = None;
                let dto = GroupDto {
                    group_id: grp_srv.clone(),
                    owner_agent_id: agt_srv.clone(),
                    member_agent_ids: vec![agt_srv.clone()],
                    pending_invite_agent_ids: Vec::new(),
                    active_device_leaves: 1,
                    mls_epoch: 0,
                    doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                    public_directory_title: None,
                    public_directory_description: None,
                    statements_b64: None,
                    waiting_statements_b64: None,
                    ..Default::default()
                };
                ("200 OK", serde_json::to_string(&dto).unwrap())
            } else if method == "GET" && path == "/v1/devices" {
                ("200 OK", "[]".to_string())
            } else if method == "GET" && path.ends_with("/mls/group-info") {
                (
                    "404 Not Found",
                    serde_json::to_string(&ApiErrorBody::new(
                        ErrorCode::NotFound,
                        "no group info",
                    ))
                    .unwrap(),
                )
            } else if method == "PUT" && path.ends_with("/mls/group-info") {
                let req_val: serde_json::Value =
                    serde_json::from_slice(body_slice).unwrap_or_default();
                let view = bba_proto::GroupInfoViewDto {
                    group_id: grp_srv.clone(),
                    epoch: 0,
                    publisher_agent_id: agt_srv.clone(),
                    publisher_device_id: format_typed_id(IdKind::Device, 36_002),
                    cipher_suite: bba_proto::CipherSuiteId::MlsPqCnsa2Level5,
                    group_info_b64: req_val["group_info_b64"].as_str().unwrap_or("").to_string(),
                    ratchet_tree_b64: req_val["ratchet_tree_b64"].as_str().map(str::to_string),
                    signature_suite: bba_proto::CipherSuiteId::MlDsa87,
                    signed_at_ms: now_ms,
                    client_nonce_b64: req_val["client_nonce_b64"].as_str().unwrap_or("").to_string(),
                    updated_at_ms: now_ms,
                    publisher_signature_b64: req_val["signature_b64"].as_str().unwrap_or("").to_string(),
                    statements_b64: None,
                    ..Default::default()
                };
                ("200 OK", serde_json::to_string(&view).unwrap())
            } else if method == "PUT" && path.contains("/docs/") {
                let dto = bba_proto::LivingDocViewDto {
                    group_id: grp_srv.clone(),
                    doc_name: ".hg/name".to_string(),
                    version: 1,
                    policy_version: 0,
                    mls_epoch: 1,
                    author_agent_id: agt_srv.clone(),
                    is_rollback_to: None,
                    created_at_ms: now_ms,
                    nonce_b64: String::new(),
                    ciphertext_b64: String::new(),
                    author_signature_b64: String::new(),
                    policy: None,
                    access: None,
                };
                ("200 OK", serde_json::to_string(&dto).unwrap())
            } else {
                ("200 OK", "{}".to_string())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let env_mls = dir.path().join("env-mls.enc");
    let flag_mls = dir.path().join("flag-mls.enc");

    let out_mls_env = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &env_ks)
        .env("HGY_MLS_STATE", &env_mls)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &server_url, "group", "create"])
        .output()
        .await?;
    assert!(
        out_mls_env.status.success(),
        "group create with HGY_MLS_STATE failed: {}",
        String::from_utf8_lossy(&out_mls_env.stderr)
    );
    assert!(env_mls.is_file());
    assert!(!hgy_home.join("mls-state.enc").exists());

    let out_mls_flag = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_KEYSTORE", &env_ks)
        .env("HGY_MLS_STATE", &env_mls)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--server",
            &server_url,
            "--mls-state",
            flag_mls.to_str().ok_or("utf8")?,
            "group",
            "create",
        ])
        .output()
        .await?;
    assert!(
        out_mls_flag.status.success(),
        "group create with --mls-state failed: {}",
        String::from_utf8_lossy(&out_mls_flag.stderr)
    );
    assert!(flag_mls.is_file());
    assert!(!hgy_home.join("mls-state.enc").exists());

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
