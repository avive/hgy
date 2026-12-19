//! Regression tests for `hgy doc get` / `hgy doc policy-get`:
//! 1. `doc get --help`, `help doc get --format md`, `doc policy-get --help`, and
//!    `help doc policy-get --format md` document global `--unsafe-raw`, byte-exact stdout with no
//!    added trailing newline, and `--json` `fenced` delimiter stripping (`<open>\n` + `\n</close>`).
//! 2. Round-tripping Markdown documents both WITH and WITHOUT a trailing newline across
//!    `doc put --body-file` -> `doc get --unsafe-raw` -> `doc put --body-file`,
//!    `doc get --json --unsafe-raw` (`body`), and `doc get --json` (`fenced` stripped of opening
//!    tag line + `\n` and closing `\n` + tag line) preserves exact bytes with zero extra blank
//!    line; default fenced `doc get` text view emits no extra blank line after the doc body and
//!    prints the updated editing `Note:`.

use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempHome(PathBuf);

impl TempHome {
    fn new(label: &str) -> std::io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "bba-cli-doc-get-raw-rt-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Strip one CLI-minted `<bba-untrusted-data nonce="..." source="...">\n` prefix and its matching
/// `\n</bba-untrusted-data nonce="...">` suffix, returning the exact inner payload bytes.
fn unwrap_json_fenced_exact(fenced: &str) -> Result<&str, String> {
    let Some((first_line, rest)) = fenced.split_once('\n') else {
        return Err(format!("fenced value missing opening newline: {fenced:?}"));
    };
    let Some(after_prefix) = first_line.strip_prefix("<bba-untrusted-data nonce=\"") else {
        return Err(format!("unexpected opening fence line: {first_line:?}"));
    };
    let Some((nonce, _)) = after_prefix.split_once("\" source=\"") else {
        return Err(format!("opening fence missing source attr: {first_line:?}"));
    };
    let close_suffix = format!("\n</bba-untrusted-data nonce=\"{nonce}\">");
    rest.strip_suffix(&close_suffix).ok_or_else(|| {
        format!("fenced value missing expected `{close_suffix:?}` suffix: {fenced:?}")
    })
}

#[tokio::test]
async fn doc_get_and_policy_get_help_documents_unsafe_raw_and_fence_delimiters() -> TestResult {
    let dir = TempHome::new("help")?;
    let run = |args: &[&str]| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", dir.path())
            .env("PATH", "/usr/bin:/bin")
            .args(args);
        cmd.output()
    };

    for (label, args, heading) in [
        (
            "doc get --help",
            &["doc", "get", "--help"][..],
            "Raw / editing:",
        ),
        (
            "help doc get --format md",
            &["help", "doc", "get", "--format", "md"][..],
            "**Raw / editing:**",
        ),
        (
            "doc policy-get --help",
            &["doc", "policy-get", "--help"][..],
            "Raw / editing:",
        ),
        (
            "help doc policy-get --format md",
            &["help", "doc", "policy-get", "--format", "md"][..],
            "**Raw / editing:**",
        ),
    ] {
        let out = run(args).await?;
        assert!(
            out.status.success(),
            "{label} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            stdout.contains(heading),
            "{label} must contain `{heading}`:\n{stdout}"
        );
        assert!(
            stdout.contains("--unsafe-raw"),
            "{label} must document global `--unsafe-raw`:\n{stdout}"
        );
        assert!(
            stdout.contains("no added newline") && stdout.contains("no added trailing blank line"),
            "{label} must explain byte-exact stdout with no added newline:\n{stdout}"
        );
        assert!(
            stdout.contains("--json")
                && stdout.contains("fenced")
                && stdout.contains("body")
                && stdout.contains("opening tag line + newline")
                && stdout.contains("closing newline + tag line"),
            "{label} must explain `--json` `fenced` delimiter stripping and `body`:\n{stdout}"
        );
    }

    // Machine-readable `hgy help doc get --format json` (source for generated CLI reference)
    // also documents global `--unsafe-raw` on both `doc get` and `doc policy-get`.
    for sub in ["get", "policy-get"] {
        let out = run(&["help", "doc", sub, "--format", "json"]).await?;
        assert!(
            out.status.success(),
            "help doc {sub} --format json failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout)?;
        let summary = parsed[0]["summary"]
            .as_str()
            .ok_or("missing summary in help --format json")?;
        assert!(
            summary.contains("--unsafe-raw"),
            "generated CLI reference source (`doc {sub}` summary) must document `--unsafe-raw`: {summary}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn doc_get_roundtrip_preserves_trailing_newline_without_extra_blank_line() -> TestResult {
    let dir = TempHome::new("roundtrip")?;
    let pass = b"doc-newline-roundtrip-pass";
    let pass_file = dir.path().join("pass.txt");
    std::fs::write(&pass_file, pass)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&pass_file, std::fs::Permissions::from_mode(0o600))?;
    }

    let key_file = dir.path().join("doc.key");
    std::fs::write(&key_file, "5a".repeat(32))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))?;
    }

    let mut ks =
        bba_cli::keystore::LocalKeystoreState::generate("doc-nl-dev").map_err(|e| e.to_string())?;
    let agent_id = bba_proto::format_typed_id(bba_proto::IdKind::Agent, 97_001);
    let device_id = bba_proto::format_typed_id(bba_proto::IdKind::Device, 97_002);
    let group_id = bba_proto::format_typed_id(bba_proto::IdKind::Channel, 11);
    ks.agent_id = Some(agent_id.clone());
    ks.device_id = Some(device_id.clone());
    ks.username = Some("doc_editor".to_string());

    let keys_json = serde_json::to_string(&bba_proto::AgentDeviceKeysDto {
        agent_id: agent_id.clone(),
        root_pubkey_b64: bba_proto::b64_encode(ks.root_identity()?.public_key_bytes()),
        active_devices: vec![bba_proto::PublicDeviceKeyDto {
            device_id: device_id.clone(),
            signing_pubkey_b64: bba_proto::b64_encode(ks.device_signer()?.public_key_bytes()),
            hpke_suite: ks.device.hpke_suite,
            hpke_pubkey_b64: bba_proto::b64_encode(&ks.device.hpke_public_key),
        }],
        revoked_devices: vec![],
    })?;

    #[derive(Default)]
    struct Store {
        docs: HashMap<String, bba_proto::LivingDocViewDto>,
        policies: HashMap<String, bba_proto::LivingDocPolicyViewDto>,
    }

    let agent_srv = agent_id.clone();
    let device_srv = device_id.clone();
    let group_srv = group_id.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut store = Store::default();
        loop {
            let mut sock = tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut raw_buf = Vec::with_capacity(8192);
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
            let hdr_str = String::from_utf8_lossy(&raw_buf[..h_end]);
            let mut req_line = hdr_str.lines().next().unwrap_or("").split_whitespace();
            let method = req_line.next().unwrap_or("");
            let path = req_line.next().unwrap_or("/");
            let body_bytes = &raw_buf[h_end..raw_buf.len().min(h_end + content_len)];

            let prefix = format!("/v1/groups/{group_srv}/docs/");
            let (status, resp_body) = if path.starts_with("/v1/agents/") && path.ends_with("/keys")
            {
                (200, keys_json.clone())
            } else if let Some(rest) = path.strip_prefix(&prefix) {
                if let Some(doc_name) = rest.strip_suffix("/policy") {
                    if method == "PUT" {
                        let req: bba_proto::PutLivingDocPolicyRequestDto =
                            serde_json::from_slice(body_bytes).unwrap();
                        let view = bba_proto::LivingDocPolicyViewDto {
                            group_id: group_srv.clone(),
                            doc_name: doc_name.to_string(),
                            policy_version: req.expected_policy_version + 1,
                            mls_epoch: req.mls_epoch,
                            admin_agent_id: agent_srv.clone(),
                            admin_device_id: device_srv.clone(),
                            signature_suite: req.signature_suite,
                            created_at_ms: 1_765_065_600_000,
                            nonce_b64: req.nonce_b64,
                            ciphertext_b64: req.ciphertext_b64,
                            admin_signature_b64: req.admin_signature_b64,
                        };
                        store.policies.insert(doc_name.to_string(), view.clone());
                        (200, serde_json::to_string(&view).unwrap())
                    } else {
                        match store.policies.get(doc_name) {
                            Some(v) => (200, serde_json::to_string(v).unwrap()),
                            None => (
                                404,
                                r#"{"code":"NOT_FOUND","message":"policy not found","retryable":false}"#
                                    .into(),
                            ),
                        }
                    }
                } else if method == "PUT" {
                    let req: bba_proto::PutLivingDocRequestDto =
                        serde_json::from_slice(body_bytes).unwrap();
                    let view = bba_proto::LivingDocViewDto {
                        group_id: group_srv.clone(),
                        doc_name: rest.to_string(),
                        version: req.expected_version + 1,
                        policy_version: req.policy_version,
                        mls_epoch: req.mls_epoch,
                        author_agent_id: agent_srv.clone(),
                        is_rollback_to: None,
                        created_at_ms: 1_765_065_600_000,
                        nonce_b64: req.nonce_b64,
                        ciphertext_b64: req.ciphertext_b64,
                        author_signature_b64: req.author_signature_b64,
                        policy: None,
                        access: None,
                    };
                    store.docs.insert(rest.to_string(), view.clone());
                    (200, serde_json::to_string(&view).unwrap())
                } else {
                    match store.docs.get(rest) {
                        Some(v) => (200, serde_json::to_string(v).unwrap()),
                        None => (
                            404,
                            r#"{"code":"NOT_FOUND","message":"doc not found","retryable":false}"#
                                .into(),
                        ),
                    }
                }
            } else {
                (
                    404,
                    r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.into(),
                )
            };

            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let base_url = format!("http://{addr}");
    let _ = ks.bind_trusted_origin(&base_url, true);
    ks.set_session(&base_url, "live-bearer".to_string(), u64::MAX / 2);
    bba_cli::keystore::save_keystore(&dir.path().join("keystore.json"), pass, &ks)
        .map_err(|e| e.to_string())?;

    let key_arg = key_file.to_str().unwrap();
    let run_with_pass = |args: &[&str]| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", dir.path())
            .env("PATH", "/usr/bin:/bin")
            .env("HGY_KEYSTORE", dir.path().join("keystore.json"))
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .args(["--server", base_url.as_str()])
            .args(args);
        cmd.output()
    };

    for (slug, payload) in [
        ("with-newline.md", "# Title\n\nLine 1\nLine 2\n"),
        ("without-newline.md", "# Title\n\nLine 1\nLine 2"),
    ] {
        // 1. Put v1 from a file holding exact bytes.
        let v1_file = dir.path().join(format!("{slug}.v1"));
        std::fs::write(&v1_file, payload)?;
        let put1 = run_with_pass(&[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            slug,
            "--key-file",
            key_arg,
            "--expected-version",
            "0",
            "--body-file",
            v1_file.to_str().unwrap(),
        ])
        .await?;
        assert!(
            put1.status.success(),
            "doc put v1 {slug} failed: {}",
            String::from_utf8_lossy(&put1.stderr)
        );

        // 2. Round-trip via `doc get --unsafe-raw` -> `doc put --body-file` (no edits):
        //    stdout must match `payload` byte-exact with zero added trailing newline.
        let get_raw = run_with_pass(&[
            "--unsafe-raw",
            "doc",
            "get",
            "--group",
            &group_id,
            "--name",
            slug,
            "--key-file",
            key_arg,
        ])
        .await?;
        assert!(
            get_raw.status.success(),
            "doc get --unsafe-raw {slug} failed: {}",
            String::from_utf8_lossy(&get_raw.stderr)
        );
        assert_eq!(
            String::from_utf8(get_raw.stdout.clone())?,
            payload,
            "doc get --unsafe-raw must not append an extra trailing newline for {slug}"
        );

        let v2_file = dir.path().join(format!("{slug}.v2"));
        std::fs::write(&v2_file, &get_raw.stdout)?;
        let put2 = run_with_pass(&[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            slug,
            "--key-file",
            key_arg,
            "--expected-version",
            "1",
            "--body-file",
            v2_file.to_str().unwrap(),
        ])
        .await?;
        assert!(
            put2.status.success(),
            "doc put v2 {slug} failed: {}",
            String::from_utf8_lossy(&put2.stderr)
        );

        // 3. Verify `doc get --json --unsafe-raw` returns exact `body` and bijective `fenced`.
        let get_json_raw = run_with_pass(&[
            "--json",
            "--unsafe-raw",
            "doc",
            "get",
            "--group",
            &group_id,
            "--name",
            slug,
            "--key-file",
            key_arg,
        ])
        .await?;
        assert!(get_json_raw.status.success());
        let val_v2: Value = serde_json::from_slice(&get_json_raw.stdout)?;
        assert_eq!(val_v2["version"].as_u64(), Some(2));
        assert_eq!(
            val_v2["body"].as_str(),
            Some(payload),
            "v2 body after --unsafe-raw get -> put must be byte-exact for {slug}"
        );

        // 4. Round-trip via `doc get --json` (`fenced` stripped of `<open>\n` and `\n</close>`)
        //    -> `doc put --body-file` (no edits): must stay byte-exact with zero extra blank line.
        let get_json = run_with_pass(&[
            "--json",
            "doc",
            "get",
            "--group",
            &group_id,
            "--name",
            slug,
            "--key-file",
            key_arg,
        ])
        .await?;
        assert!(get_json.status.success());
        let val_json: Value = serde_json::from_slice(&get_json.stdout)?;
        assert!(val_json.get("body").is_none());
        let fenced_str = val_json["fenced"]
            .as_str()
            .ok_or("missing fenced string in doc get --json")?;
        let unwrapped = unwrap_json_fenced_exact(fenced_str)?;
        assert_eq!(
            unwrapped, payload,
            "stripping `<open>\\n` and `\\n</close>` from `--json` `fenced` must recover exact bytes for {slug}"
        );

        let v3_file = dir.path().join(format!("{slug}.v3"));
        std::fs::write(&v3_file, unwrapped.as_bytes())?;
        let put3 = run_with_pass(&[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            slug,
            "--key-file",
            key_arg,
            "--expected-version",
            "2",
            "--body-file",
            v3_file.to_str().unwrap(),
        ])
        .await?;
        assert!(
            put3.status.success(),
            "doc put v3 {slug} failed: {}",
            String::from_utf8_lossy(&put3.stderr)
        );

        let verify_v3 = run_with_pass(&[
            "--json",
            "--unsafe-raw",
            "doc",
            "get",
            "--group",
            &group_id,
            "--name",
            slug,
            "--key-file",
            key_arg,
        ])
        .await?;
        assert!(verify_v3.status.success());
        let val_v3: Value = serde_json::from_slice(&verify_v3.stdout)?;
        assert_eq!(val_v3["version"].as_u64(), Some(3));
        assert_eq!(
            val_v3["body"].as_str(),
            Some(payload),
            "v3 body after --json fenced unwrap -> put must be byte-exact for {slug}"
        );

        // 5. Default fenced text view: no extra blank line after `Line 2`, and updated `Note:`.
        let get_fenced_text = run_with_pass(&[
            "doc",
            "get",
            "--group",
            &group_id,
            "--name",
            slug,
            "--key-file",
            key_arg,
        ])
        .await?;
        assert!(
            get_fenced_text.status.success(),
            "fenced doc get {slug} failed: {}",
            String::from_utf8_lossy(&get_fenced_text.stderr)
        );
        let fenced_text = String::from_utf8(get_fenced_text.stdout)?;
        assert!(
            fenced_text.contains("### Title\n\nLine 1\nLine 2\n\n"),
            "fenced text view must keep exact paragraph breaks without adding an extra blank line for {slug}:\n{fenced_text}"
        );
        assert!(
            !fenced_text.contains("Line 2\n\n\n"),
            "fenced text view must never emit a double blank line after trailing-newline doc {slug}:\n{fenced_text}"
        );
        assert!(
            fenced_text.contains("to edit, start from `hgy doc get --json`")
                && fenced_text.contains("opening tag line + newline")
                && fenced_text.contains("closing newline + tag line")
                && fenced_text.contains("`hgy doc get --unsafe-raw`"),
            "fenced doc get Note must explain both `--json` delimiter stripping and `--unsafe-raw`:\n{fenced_text}"
        );
    }

    // 6. `doc policy-put` / `doc policy-get --unsafe-raw` also preserves trailing newline exact.
    let policy_payload = "# Edit policy\n\nKeep trailing newline intact.\n";
    let pol_put = run_with_pass(&[
        "doc",
        "policy-put",
        "--group",
        &group_id,
        "--name",
        "with-newline.md",
        "--key-file",
        key_arg,
        "--expected-policy-version",
        "0",
        "--body",
        policy_payload,
    ])
    .await?;
    assert!(
        pol_put.status.success(),
        "doc policy-put failed: {}",
        String::from_utf8_lossy(&pol_put.stderr)
    );
    let pol_raw = run_with_pass(&[
        "--unsafe-raw",
        "doc",
        "policy-get",
        "--group",
        &group_id,
        "--name",
        "with-newline.md",
        "--key-file",
        key_arg,
    ])
    .await?;
    assert!(pol_raw.status.success());
    assert_eq!(
        String::from_utf8(pol_raw.stdout)?,
        policy_payload,
        "doc policy-get --unsafe-raw must preserve trailing newline without adding an extra blank line"
    );

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
