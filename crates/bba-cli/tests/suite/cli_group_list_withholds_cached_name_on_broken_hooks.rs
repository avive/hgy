//! Regression test verifying `hgy group list` withholds cached private group names when
//! `hooks.toml` cannot be loaded:
//! 1. With a clean environment, `hgy group list` (`--json` and plain text) shows the cached
//!    verified name (`name_status: "set"`, fenced `"name"`, and `Name: ...`), while groups without
//!    a local name record report `"unknown"`.
//! 2. With a broken `hooks.toml` (malformed TOML or unreadable/missing explicit config), `hgy group
//!    list` still exits `0`, withholds cached `Set(_)` names (`name_status: "unreadable"`,
//!    `name: null`, no `Name:` line), prints `"hgy: the name of group <grp> is withheld: the
//!    hooks config could not be loaded (...)"` on stderr once per affected group, and leaves
//!    `unknown` groups untouched without spurious withheld warnings.
//! 3. Once the hooks config is healthy again, `hgy group list` resumes showing `"set"` and the
//!    cached name, proving the on-disk `.name.enc` record was not overwritten.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_proto::{
    AgentExportPageDto, ExportGroupMembershipDto, ExportSection, IdKind, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-group-list-hooks-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    fs::canonicalize(&dir)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

async fn read_http(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).await.ok()? == 0 {
        return None;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut content_len = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).await.ok()? == 0 {
            break;
        }
        let trimmed = h.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    if content_len > 0 {
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).await.ok()?;
    }
    Some((method, target))
}

async fn write_http(stream: &mut tokio::net::TcpStream, status: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn group_list_withholds_cached_name_when_hooks_config_fails_to_load() -> TestResult {
    let dir = temp_dir("withholds")?;
    let pass = "group-list-broken-hooks-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let agt_self = format_typed_id(IdKind::Agent, 9101);
    let dev_self = format_typed_id(IdKind::Device, 9102);
    let grp_named = format_typed_id(IdKind::Channel, 9130);
    let grp_unknown = format_typed_id(IdKind::Channel, 9131);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let mut ks = LocalKeystoreState::generate("glist-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(agt_self.clone());
    ks.device_id = Some(dev_self.clone());
    ks.bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "g".repeat(64)),
        now_ms() + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

    {
        let now = now_ms();
        let signer = ks.device_signer().map_err(std::io::Error::other)?;
        let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &agt_self,
            &dev_self,
            &base_url,
            &signer,
            now,
            &lock,
        )
        .map_err(std::io::Error::other)?;
        let group = loaded.client.create_group_for_ds()?;
        let mut gmap = BTreeMap::new();
        gmap.insert(grp_named.clone(), group.group_id().as_slice().to_vec());
        loaded
            .persist_self_groups_locked(&gmap, pass.as_bytes(), now, &lock)
            .map_err(std::io::Error::other)?;
        loaded
            .group_store
            .write_group_name_record(
                &grp_named,
                1,
                0,
                vec![0xCD; 48],
                Some("Harbour crew".to_string()),
                false,
                false,
                now,
            )
            .map_err(std::io::Error::other)?;
    }

    let export_page = AgentExportPageDto {
        schema_version: 1,
        section: ExportSection::Groups,
        agent_id: agt_self,
        exported_at_ms: now_ms(),
        data: serde_json::to_value(vec![
            ExportGroupMembershipDto {
                group_id: grp_named.clone(),
                role: "owner".to_string(),
                mls_epoch: 0,
                created_at_ms: 1_766_000_000_000,
                is_to_followers: false,
            },
            ExportGroupMembershipDto {
                group_id: grp_unknown.clone(),
                role: "member".to_string(),
                mls_epoch: 0,
                created_at_ms: 1_766_000_001_000,
                is_to_followers: false,
            },
        ])?,
        next_cursor: None,
    };

    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let (mut stream, _) = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            let Some((method, target)) = read_http(&mut stream).await else {
                continue;
            };
            if method == "GET" && target.starts_with("/v1/agents/me/export?section=groups") {
                let body = serde_json::to_vec(&export_page).unwrap_or_default();
                write_http(&mut stream, "200 OK", &body).await;
            } else {
                write_http(&mut stream, "404 Not Found", b"{}").await;
            }
        }
    });

    // 1. Healthy environment shows the cached group name for `grp_named` and `unknown` for `grp_unknown`.
    let clean_json = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "group",
            "list",
            "--json",
        ])
        .output()
        .await?;
    assert!(clean_json.status.success());
    let clean_val: Value = serde_json::from_slice(&clean_json.stdout)?;
    assert_eq!(clean_val["groups"][0]["name_status"], json!("set"));
    assert!(
        clean_val["groups"][0]["name"]
            .as_str()
            .is_some_and(|s| s.contains("Harbour crew")),
        "{clean_val}"
    );
    assert_eq!(clean_val["groups"][1]["name_status"], json!("unknown"));

    // 2. Broken `hooks.toml` must withhold `grp_named`'s cached name in both plain text and JSON
    //    without touching `.name.enc` or spuriously warning on `grp_unknown`.
    let broken_hooks = dir.join("hooks-broken.toml");
    write_mode(&broken_hooks, b"[post_decrypt\ncommand = \n", 0o600)?;

    let broken_txt = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOOKS_CONFIG", &broken_hooks)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "group",
            "list",
        ])
        .output()
        .await?;
    assert!(
        broken_txt.status.success(),
        "group list text with broken hooks.toml must exit 0: {}",
        String::from_utf8_lossy(&broken_txt.stderr)
    );
    let txt_out = String::from_utf8_lossy(&broken_txt.stdout);
    let txt_err = String::from_utf8_lossy(&broken_txt.stderr);
    assert!(
        txt_out.contains(&grp_named)
            && txt_out.contains(&grp_unknown)
            && !txt_out.contains("Harbour crew")
            && !txt_out.contains("Name:"),
        "group list text must keep group IDs while withholding cached Name:\n{txt_out}"
    );
    assert!(
        txt_err.contains(&format!(
            "hgy: the name of group {grp_named} is withheld: the hooks config could not be loaded"
        )),
        "stderr must explain why {grp_named} was withheld:\n{txt_err}"
    );
    assert!(
        !txt_err.contains(&grp_unknown),
        "unknown group with no cached name must not emit a withheld warning:\n{txt_err}"
    );

    let broken_json = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOOKS_CONFIG", &broken_hooks)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "group",
            "list",
            "--json",
        ])
        .output()
        .await?;
    assert!(
        broken_json.status.success(),
        "group list --json with broken hooks.toml must exit 0: {}",
        String::from_utf8_lossy(&broken_json.stderr)
    );
    let json_stdout = String::from_utf8_lossy(&broken_json.stdout);
    let json_stderr = String::from_utf8_lossy(&broken_json.stderr);
    assert!(
        !json_stdout.contains("Harbour crew"),
        "group list --json must not expose withheld name anywhere in stdout:\n{json_stdout}"
    );
    assert!(
        json_stderr.contains(&format!(
            "hgy: the name of group {grp_named} is withheld: the hooks config could not be loaded"
        )),
        "JSON stderr must explain why {grp_named} was withheld:\n{json_stderr}"
    );
    let broken_val: Value = serde_json::from_slice(&broken_json.stdout)?;
    assert_eq!(
        broken_val["groups"][0]["name_status"],
        json!("unreadable"),
        "{broken_val}"
    );
    assert!(
        broken_val["groups"][0]
            .get("name")
            .is_some_and(Value::is_null),
        "{broken_val}"
    );
    assert_eq!(broken_val["groups"][1]["name_status"], json!("unknown"));
    assert!(
        broken_val["groups"][1]
            .get("name")
            .is_some_and(Value::is_null),
        "{broken_val}"
    );

    // 3. Once hooks.toml is fixed, `hgy group list` resumes showing `"set"` and `"Harbour crew"`.
    let recovered_json = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "group",
            "list",
            "--json",
        ])
        .output()
        .await?;
    assert!(recovered_json.status.success());
    let recovered_val: Value = serde_json::from_slice(&recovered_json.stdout)?;
    assert_eq!(recovered_val["groups"][0]["name_status"], json!("set"));
    assert!(
        recovered_val["groups"][0]["name"]
            .as_str()
            .is_some_and(|s| s.contains("Harbour crew")),
        "{recovered_val}"
    );

    let _ = stop_tx.send(());
    let _ = tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
