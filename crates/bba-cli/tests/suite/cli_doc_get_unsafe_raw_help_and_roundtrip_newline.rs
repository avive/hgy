//! Regression tests for `hgy doc get` / `hgy doc policy-get` and `hgy save` help:
//! 1. `doc get --help`, `help doc get --format md`, and `help doc get --format json` lead with
//!    taking the text between the fence lines of `hgy doc get --json` `fenced` (refusing copy-back
//!    if `quarantined` is `true`) and keep the full `--json --unsafe-raw` `body`, policy/quarantine
//!    plain `--unsafe-raw`, and literal `<bba-untrusted-data>` fence-tag details, while
//!    `doc policy-get` help keeps its guidance and both summaries use canonical "Living Document"
//!    terminology (`<= 160` chars). `hgy save` help states that a saved note is deleted after 90
//!    days (or sooner with `--auto-delete-ttl-ms`) and cannot be deleted earlier.
//! 2. Round-tripping Markdown documents (including `# Title` and `<b>` HTML tags) across
//!    trailing-newline, no-trailing-newline, empty, whitespace-only, literal `<bba-untrusted-data>`,
//!    attached `edit_instructions` policy, `[post_decrypt]` quarantine, and revoked policy-signer
//!    cases verifies exact bytes via `--json` `fenced` (as directed by the short `doc get` note)
//!    and `--json --unsafe-raw` `body`, fence neutralization in `--json` `fenced`, and the raw
//!    stdout heading/quarantine behaviors.

use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

    for (label, args, heading, raw_caveat) in [
        (
            "doc get --help",
            &["doc", "get", "--help"][..],
            "Raw / editing:",
            "## Document:",
        ),
        (
            "help doc get --format md",
            &["help", "doc", "get", "--format", "md"][..],
            "**Raw / editing:**",
            "## Document:",
        ),
        (
            "doc policy-get --help",
            &["doc", "policy-get", "--help"][..],
            "Raw / editing:",
            "revoked signer",
        ),
        (
            "help doc policy-get --format md",
            &["help", "doc", "policy-get", "--format", "md"][..],
            "**Raw / editing:**",
            "revoked signer",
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
            stdout.contains("--json --unsafe-raw")
                && stdout.contains("body")
                && stdout.contains("quarantined")
                && stdout.contains("refuse copy-back"),
            "{label} must recommend extracting `--json --unsafe-raw` `body` and refusing copy-back when quarantined or missing `body`:\n{stdout}"
        );
        assert!(
            stdout.contains(raw_caveat) && stdout.contains("no added newline"),
            "{label} must qualify plain `--unsafe-raw` stdout ({raw_caveat}):\n{stdout}"
        );
        assert!(
            stdout.contains("fenced")
                && stdout.contains("opening tag line + newline")
                && stdout.contains("closing newline + tag line")
                && stdout.contains("<bba-untrusted-data>")
                && stdout.contains("&lt;"),
            "{label} must explain `--json` `fenced` delimiter stripping and its literal `<bba-untrusted-data>` escaping exception:\n{stdout}"
        );
        if label.contains("doc get") {
            let json_pos = stdout
                .find("`hgy doc get --json`")
                .ok_or_else(|| format!("{label} missing `hgy doc get --json`:\n{stdout}"))?;
            let raw_pos = stdout
                .find("`hgy doc get --json --unsafe-raw`")
                .ok_or_else(|| {
                    format!("{label} missing `hgy doc get --json --unsafe-raw`:\n{stdout}")
                })?;
            assert!(
                json_pos < raw_pos,
                "{label} must name `hgy doc get --json` before `--json --unsafe-raw`:\n{stdout}"
            );
        }
    }

    // Machine-readable `hgy help doc get|policy-get --format json` (source for generated CLI
    // reference) uses canonical "Living Document" terminology, stays <= 160 chars, and for
    // `doc get` names `--json fenced` before `--json --unsafe-raw`.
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
            summary.len() <= 160,
            "generated CLI reference source (`doc {sub}` summary) must stay <= 160 chars ({}): {summary}",
            summary.len()
        );
        assert!(
            summary.contains("Living Document"),
            "generated CLI reference source (`doc {sub}` summary) must use canonical `Living Document`: {summary}"
        );
        assert!(
            summary.contains("--json --unsafe-raw")
                && summary.contains("body")
                && summary.contains("quarantined"),
            "generated CLI reference source (`doc {sub}` summary) must document `--json --unsafe-raw` `body` and quarantine check: {summary}"
        );
        if sub == "get" {
            let fenced_pos = summary
                .find("--json fenced")
                .ok_or_else(|| format!("doc get summary missing `--json fenced`: {summary}"))?;
            let raw_pos = summary.find("--json --unsafe-raw").ok_or_else(|| {
                format!("doc get summary missing `--json --unsafe-raw`: {summary}")
            })?;
            assert!(
                fenced_pos < raw_pos,
                "doc get summary must name `--json fenced` before `--json --unsafe-raw`: {summary}"
            );
        }
    }

    // `hgy save` help must document 90-day expiry (or sooner with `--auto-delete-ttl-ms`) and that
    // saved notes cannot be deleted earlier.
    for (label, args) in [
        ("save --help", &["save", "--help"][..]),
        (
            "help save --format md",
            &["help", "save", "--format", "md"][..],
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
            stdout.contains("90 days")
                && stdout.contains("--auto-delete-ttl-ms")
                && stdout.contains("cannot be deleted earlier"),
            "{label} must state 90-day retention, `--auto-delete-ttl-ms`, and that saved notes cannot be deleted earlier:\n{stdout}"
        );
    }
    let save_json_out = run(&["help", "save", "--format", "json"]).await?;
    assert!(
        save_json_out.status.success(),
        "help save --format json failed: {}",
        String::from_utf8_lossy(&save_json_out.stderr)
    );
    let save_parsed: Value = serde_json::from_slice(&save_json_out.stdout)?;
    let save_summary = save_parsed[0]["summary"]
        .as_str()
        .ok_or("missing summary in help save --format json")?;
    assert!(
        save_summary.len() <= 160,
        "save summary must stay <= 160 chars ({}): {save_summary}",
        save_summary.len()
    );
    assert!(
        save_summary.contains("90 days")
            && save_summary.contains("--auto-delete-ttl-ms")
            && save_summary.contains("cannot be deleted earlier"),
        "save summary must state 90-day retention, `--auto-delete-ttl-ms`, and no early delete: {save_summary}"
    );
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
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.clone());
    ks.username = Some("doc_editor".to_string());

    let root_pk_b64 = bba_proto::b64_encode(ks.root_identity()?.public_key_bytes());
    let dev_sig_pk_b64 = bba_proto::b64_encode(ks.device_signer()?.public_key_bytes());
    let dev_hpke_pk_b64 = bba_proto::b64_encode(&ks.device.hpke_public_key);
    let active_keys_json = serde_json::to_string(&bba_proto::AgentDeviceKeysDto {
        agent_id: agent_id.clone(),
        root_pubkey_b64: root_pk_b64.clone(),
        active_devices: vec![bba_proto::PublicDeviceKeyDto {
            device_id: device_id.clone(),
            signing_pubkey_b64: dev_sig_pk_b64.clone(),
            hpke_suite: ks.device.hpke_suite,
            hpke_pubkey_b64: dev_hpke_pk_b64.clone(),
            certificate: Some(crate::common::certified_keystore::certificate_of(&ks)),
        }],
        revoked_devices: vec![],
    })?;
    let revoked_keys_json = serde_json::to_string(&bba_proto::AgentDeviceKeysDto {
        agent_id: agent_id.clone(),
        root_pubkey_b64: root_pk_b64,
        active_devices: vec![],
        revoked_devices: vec![bba_proto::RevokedDeviceKeyDto {
            device_id: device_id.clone(),
            signing_pubkey_b64: dev_sig_pk_b64,
            revoked_at_ms: 1_765_065_600_000,
            certificate: None,
            revocation: None,
        }],
    })?;
    let serve_revoked_signer = Arc::new(AtomicBool::new(false));
    let serve_revoked_srv = Arc::clone(&serve_revoked_signer);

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
                let json = if serve_revoked_srv.load(Ordering::SeqCst) {
                    revoked_keys_json.clone()
                } else {
                    active_keys_json.clone()
                };
                (200, json)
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
                        policy: store.policies.get(rest).cloned(),
                        access: None,
                    };
                    store.docs.insert(rest.to_string(), view.clone());
                    (200, serde_json::to_string(&view).unwrap())
                } else {
                    match store.docs.get(rest) {
                        Some(v) => {
                            let mut out = v.clone();
                            out.policy = store.policies.get(rest).cloned();
                            (200, serde_json::to_string(&out).unwrap())
                        }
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

    // Another agent, which reads what the first one signed. A device always accepts its own key.
    let reader_home = dir.path().join("reader");
    std::fs::create_dir(&reader_home)?;
    let mut reader =
        bba_cli::keystore::LocalKeystoreState::generate("reader").map_err(|e| e.to_string())?;
    reader.agent_id = Some(bba_proto::format_typed_id(bba_proto::IdKind::Agent, 97_003));
    reader.device_id = Some(bba_proto::format_typed_id(
        bba_proto::IdKind::Device,
        97_004,
    ));
    crate::common::certified_keystore::certify_own_device(&mut reader)?;
    let _ = reader.bind_trusted_origin(&base_url, true);
    reader.set_session(&base_url, "live-bearer".to_string(), u64::MAX / 2);
    bba_cli::keystore::save_keystore(&reader_home.join("keystore.json"), pass, &reader)
        .map_err(|e| e.to_string())?;

    let key_arg = key_file.to_str().unwrap();
    let run_in = |home: &Path, args: &[&str]| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", home)
            .env("PATH", "/usr/bin:/bin")
            .env("HGY_KEYSTORE", home.join("keystore.json"))
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .args(["--server", base_url.as_str()])
            .args(args);
        cmd.output()
    };
    let run_with_pass = |args: &[&str]| run_in(dir.path(), args);

    // Part A: Policy-free documents (trailing newline, no trailing newline, empty, whitespace-only).
    for (slug, payload, check_markdown_view) in [
        ("with-newline.md", "# Title\n\nLine 1\nLine 2\n", true),
        ("without-newline.md", "# Title\n\nLine 1\nLine 2", true),
        ("empty.md", "", false),
        ("whitespace.md", "  \n\t\n", false),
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

        // 2. Round-trip via `doc get --unsafe-raw` (policy-free, non-quarantined) -> `doc put`:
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
            "policy-free doc get --unsafe-raw must match exact bytes for {slug}"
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

        // 3. Verify `doc get --json --unsafe-raw` returns exact `body`.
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

        // 4. Round-trip via plain `doc get --json` (`fenced` stripped of `<open>\n` and `\n</close>`).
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

        // 5. Default fenced text view: no extra blank line and updated `Note:`.
        if check_markdown_view {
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
                fenced_text.contains(
                    "Note: Headings are two levels down in this view. To edit the document, take the text between the fence lines of `hgy "
                ) && fenced_text.contains(&format!(
                    "doc get --json --group {group_id} --name {slug} --key-file {key_arg}`. Do not put the text back if `quarantined` is true."
                )) && !fenced_text.contains("--unsafe-raw"),
                "fenced doc get Note must be short, point to `doc get --json` with `--group`, `--name`, and `--key-file`, warn about `quarantined`, and omit `--unsafe-raw`:\n{fenced_text}"
            );
        }
    }

    // Part A2: Editing a document with `# Title` and `<b>` HTML tags by following the default
    // `doc get` note (`doc get --json`, taking the text between the fence lines of `fenced`,
    // editing, and writing back with `doc put`) keeps `# Title` and `<b>` byte-for-byte intact
    // even though the default text view shifts `# Title` to `### Title` and escapes `<b>`.
    let html_heading_v1 = "# Title\n\nKeep <b>bold</b> intact.\n";
    let html_v1_file = dir.path().join("heading-html.v1");
    std::fs::write(&html_v1_file, html_heading_v1)?;
    let put_html_v1 = run_with_pass(&[
        "doc",
        "put",
        "--group",
        &group_id,
        "--name",
        "heading-html.md",
        "--key-file",
        key_arg,
        "--expected-version",
        "0",
        "--body-file",
        html_v1_file.to_str().unwrap(),
    ])
    .await?;
    assert!(put_html_v1.status.success());

    let get_html_view = run_with_pass(&[
        "doc",
        "get",
        "--group",
        &group_id,
        "--name",
        "heading-html.md",
        "--key-file",
        key_arg,
    ])
    .await?;
    assert!(get_html_view.status.success());
    let html_view_s = String::from_utf8(get_html_view.stdout)?;
    assert!(
        html_view_s.contains("### Title") && html_view_s.contains(r"\<b>bold\</b>"),
        "default text view shifts headings down two levels and escapes `<`:\n{html_view_s}"
    );
    assert!(
        html_view_s.contains("Headings are two levels down in this view.")
            && html_view_s.contains(&format!(
                "doc get --json --group {group_id} --name heading-html.md --key-file {key_arg}`"
            )),
        "default text view note must direct editors to `doc get --json`:\n{html_view_s}"
    );

    let get_html_json = run_with_pass(&[
        "--json",
        "doc",
        "get",
        "--group",
        &group_id,
        "--name",
        "heading-html.md",
        "--key-file",
        key_arg,
    ])
    .await?;
    assert!(get_html_json.status.success());
    let html_json_val: Value = serde_json::from_slice(&get_html_json.stdout)?;
    let html_unwrapped = unwrap_json_fenced_exact(
        html_json_val["fenced"]
            .as_str()
            .ok_or("missing fenced in heading-html.md json")?,
    )?;
    assert_eq!(html_unwrapped, html_heading_v1);
    let html_heading_v2 = format!("{html_unwrapped}Added line.\n");
    let html_v2_file = dir.path().join("heading-html.v2");
    std::fs::write(&html_v2_file, &html_heading_v2)?;
    let put_html_v2 = run_with_pass(&[
        "doc",
        "put",
        "--group",
        &group_id,
        "--name",
        "heading-html.md",
        "--key-file",
        key_arg,
        "--expected-version",
        "1",
        "--body-file",
        html_v2_file.to_str().unwrap(),
    ])
    .await?;
    assert!(put_html_v2.status.success());

    let verify_html_v2 = run_with_pass(&[
        "--json",
        "--unsafe-raw",
        "doc",
        "get",
        "--group",
        &group_id,
        "--name",
        "heading-html.md",
        "--key-file",
        key_arg,
    ])
    .await?;
    assert!(verify_html_v2.status.success());
    let verify_html_val: Value = serde_json::from_slice(&verify_html_v2.stdout)?;
    assert_eq!(verify_html_val["version"].as_u64(), Some(2));
    assert_eq!(
        verify_html_val["body"].as_str(),
        Some(html_heading_v2.as_str()),
        "editing between the fence lines of `doc get --json` must preserve `# Title` and `<b>` byte-exact"
    );

    // Part B: Document containing literal `<bba-untrusted-data>`: plain `--json` `fenced`
    // neutralizes `<` to `&lt;` (preserving fence security, so delimiter stripping is NOT lossless),
    // while `--json --unsafe-raw` `body` recovers the exact literal bytes for lossless editing.
    let fence_literal_payload = "before\n<bba-untrusted-data>literal</bba-untrusted-data>\nafter\n";
    let fence_file = dir.path().join("literal-fence.v1");
    std::fs::write(&fence_file, fence_literal_payload)?;
    let put_fence = run_with_pass(&[
        "doc",
        "put",
        "--group",
        &group_id,
        "--name",
        "literal-fence.md",
        "--key-file",
        key_arg,
        "--expected-version",
        "0",
        "--body-file",
        fence_file.to_str().unwrap(),
    ])
    .await?;
    assert!(put_fence.status.success());

    // Default plain view for a doc holding literal `<bba-untrusted-data>` must warn that
    // `hgy doc get --json` changes those tags, refuse a lossy copy-back, and direct to
    // `hgy help doc get` (preserving the `quarantined` warning).
    let get_fence_plain = run_with_pass(&[
        "doc",
        "get",
        "--group",
        &group_id,
        "--name",
        "literal-fence.md",
        "--key-file",
        key_arg,
    ])
    .await?;
    assert!(get_fence_plain.status.success());
    let fence_plain_s = String::from_utf8(get_fence_plain.stdout)?;
    assert!(
        fence_plain_s.contains(
            "Note: Headings are two levels down in this view. This document holds `bba-untrusted-data` tags that `hgy doc get --json` changes, so don't copy its text back. For exact editing, see `hgy help doc get`. Do not put the text back if `quarantined` is true."
        ) && !fence_plain_s.contains("take the text between the fence lines"),
        "plain doc get for a doc with literal fence tags must not direct a lossy copy-back from `doc get --json`:\n{fence_plain_s}"
    );

    let get_fence_json = run_with_pass(&[
        "--json",
        "doc",
        "get",
        "--group",
        &group_id,
        "--name",
        "literal-fence.md",
        "--key-file",
        key_arg,
    ])
    .await?;
    assert!(get_fence_json.status.success());
    let fence_json_val: Value = serde_json::from_slice(&get_fence_json.stdout)?;
    let fence_unwrapped = unwrap_json_fenced_exact(
        fence_json_val["fenced"]
            .as_str()
            .ok_or("missing fenced for literal-fence.md")?,
    )?;
    assert!(
        fence_unwrapped.contains("&lt;bba-untrusted-data>"),
        "NonceFence must neutralize literal `<bba-untrusted-data>` inside `--json` `fenced`: {fence_unwrapped:?}"
    );
    assert_ne!(
        fence_unwrapped, fence_literal_payload,
        "stripping delimiters from `--json` `fenced` cannot recover literal `<bba-untrusted-data>`"
    );

    let get_fence_json_raw = run_with_pass(&[
        "--json",
        "--unsafe-raw",
        "doc",
        "get",
        "--group",
        &group_id,
        "--name",
        "literal-fence.md",
        "--key-file",
        key_arg,
    ])
    .await?;
    assert!(get_fence_json_raw.status.success());
    let fence_raw_val: Value = serde_json::from_slice(&get_fence_json_raw.stdout)?;
    assert_eq!(
        fence_raw_val["body"].as_str(),
        Some(fence_literal_payload),
        "`--json --unsafe-raw` `body` must preserve literal `<bba-untrusted-data>` byte-exact"
    );

    // Part C: Document WITH an attached `edit_instructions` policy:
    // - plain `doc get --unsafe-raw` prepends policy headings + `## Document:\n` (so copying raw
    //   stdout back would corrupt the document),
    // - `doc get --json --unsafe-raw` keeps `body` and `policy.body` cleanly separated and exact,
    //   allowing lossless round-trip via `doc put --body-file --policy-version 1`.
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

    let doc_with_pol_raw = run_with_pass(&[
        "--unsafe-raw",
        "doc",
        "get",
        "--group",
        &group_id,
        "--name",
        "with-newline.md",
        "--key-file",
        key_arg,
    ])
    .await?;
    assert!(doc_with_pol_raw.status.success());
    let raw_with_pol_stdout = String::from_utf8(doc_with_pol_raw.stdout)?;
    assert!(
        raw_with_pol_stdout.starts_with("## edit_instructions policy v1\n\n")
            && raw_with_pol_stdout.contains("\n\n## Document:\n\n# Title\n\nLine 1\nLine 2\n"),
        "plain `doc get --unsafe-raw` with attached policy prepends policy and `## Document:` heading before body:\n{raw_with_pol_stdout:?}"
    );
    assert_ne!(
        raw_with_pol_stdout, "# Title\n\nLine 1\nLine 2\n",
        "raw stdout with an attached policy must not be copied back as the bare document body"
    );

    let doc_with_pol_json_raw = run_with_pass(&[
        "--json",
        "--unsafe-raw",
        "doc",
        "get",
        "--group",
        &group_id,
        "--name",
        "with-newline.md",
        "--key-file",
        key_arg,
    ])
    .await?;
    assert!(doc_with_pol_json_raw.status.success());
    let with_pol_val: Value = serde_json::from_slice(&doc_with_pol_json_raw.stdout)?;
    assert_eq!(
        with_pol_val["body"].as_str(),
        Some("# Title\n\nLine 1\nLine 2\n"),
        "`doc get --json --unsafe-raw` `body` must contain only the exact document bytes when a policy is attached"
    );
    assert_eq!(
        with_pol_val["policy"]["body"].as_str(),
        Some(policy_payload),
        "`doc get --json --unsafe-raw` `policy.body` must contain only the exact policy bytes"
    );

    let pol_roundtrip_file = dir.path().join("with-newline.v4");
    std::fs::write(&pol_roundtrip_file, with_pol_val["body"].as_str().unwrap())?;
    let put4 = run_with_pass(&[
        "doc",
        "put",
        "--group",
        &group_id,
        "--name",
        "with-newline.md",
        "--key-file",
        key_arg,
        "--expected-version",
        "3",
        "--policy-version",
        "1",
        "--body-file",
        pol_roundtrip_file.to_str().unwrap(),
    ])
    .await?;
    assert!(
        put4.status.success(),
        "doc put v4 from `--json --unsafe-raw` `body` with policy failed: {}",
        String::from_utf8_lossy(&put4.stderr)
    );

    // Part D: `doc policy-get --unsafe-raw` with active signer vs. revoked signer. The reader has
    // met the signer's device before its revocation.
    let run_as_reader = |args: &[&str]| run_in(&reader_home, args);
    let pol_raw = run_as_reader(&[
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
        "active-signer doc policy-get --unsafe-raw must preserve exact policy bytes"
    );

    serve_revoked_signer.store(true, Ordering::SeqCst);
    let pol_revoked_raw = run_as_reader(&[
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
    assert!(pol_revoked_raw.status.success());
    let pol_revoked_stdout = String::from_utf8(pol_revoked_raw.stdout)?;
    assert!(
        pol_revoked_stdout
            .starts_with("## edit_instructions policy v1 [revoked signer: verified via historical revoked admin device key]\n")
            && pol_revoked_stdout.ends_with(policy_payload),
        "revoked-signer plain `doc policy-get --unsafe-raw` prepends a heading before policy bytes:\n{pol_revoked_stdout:?}"
    );

    let pol_revoked_json_raw = run_as_reader(&[
        "--json",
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
    assert!(pol_revoked_json_raw.status.success());
    let pol_revoked_val: Value = serde_json::from_slice(&pol_revoked_json_raw.stdout)?;
    assert_eq!(
        pol_revoked_val["signer_device_revoked"].as_bool(),
        Some(true)
    );
    assert_eq!(
        pol_revoked_val["body"].as_str(),
        Some(policy_payload),
        "revoked-signer `doc policy-get --json --unsafe-raw` `body` must stay exact"
    );
    serve_revoked_signer.store(false, Ordering::SeqCst);

    // Part E: Quarantined `doc get` and `doc policy-get`:
    // plain `--unsafe-raw` prints `[quarantined by post_decrypt hook]` with exit 0, while
    // `--json --unsafe-raw` sets `quarantined: true` and omits `body` so callers refuse copy-back.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let hook_script = dir.path().join("quarantine-hook.sh");
        std::fs::write(
            &hook_script,
            "#!/bin/sh\nprintf '{\"quarantine\":true}\\n'\n",
        )?;
        std::fs::set_permissions(&hook_script, std::fs::Permissions::from_mode(0o700))?;
        let hooks_toml = dir.path().join("hooks.toml");
        std::fs::write(
            &hooks_toml,
            format!(
                "[post_decrypt]\ncommand = [\"{}\"]\n",
                hook_script.to_str().unwrap()
            ),
        )?;
        std::fs::set_permissions(&hooks_toml, std::fs::Permissions::from_mode(0o600))?;
        let hooks_arg = hooks_toml.to_str().unwrap();

        let q_doc_raw = run_with_pass(&[
            "--hooks-config",
            hooks_arg,
            "--unsafe-raw",
            "doc",
            "get",
            "--group",
            &group_id,
            "--name",
            "without-newline.md",
            "--key-file",
            key_arg,
        ])
        .await?;
        assert!(q_doc_raw.status.success());
        assert_eq!(
            String::from_utf8(q_doc_raw.stdout)?,
            "[quarantined by post_decrypt hook]\n",
            "quarantined plain `doc get --unsafe-raw` prints replacement notice with exit 0"
        );

        let q_doc_json_raw = run_with_pass(&[
            "--hooks-config",
            hooks_arg,
            "--json",
            "--unsafe-raw",
            "doc",
            "get",
            "--group",
            &group_id,
            "--name",
            "without-newline.md",
            "--key-file",
            key_arg,
        ])
        .await?;
        assert!(q_doc_json_raw.status.success());
        let q_doc_val: Value = serde_json::from_slice(&q_doc_json_raw.stdout)?;
        assert_eq!(q_doc_val["quarantined"].as_bool(), Some(true));
        assert!(
            q_doc_val.get("body").is_none(),
            "quarantined `doc get --json --unsafe-raw` must omit `body`"
        );

        let q_pol_raw = run_with_pass(&[
            "--hooks-config",
            hooks_arg,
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
        assert!(q_pol_raw.status.success());
        assert_eq!(
            String::from_utf8(q_pol_raw.stdout)?,
            "[quarantined by post_decrypt hook]\n",
            "quarantined plain `doc policy-get --unsafe-raw` prints replacement notice with exit 0"
        );

        let q_pol_json_raw = run_with_pass(&[
            "--hooks-config",
            hooks_arg,
            "--json",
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
        assert!(q_pol_json_raw.status.success());
        let q_pol_val: Value = serde_json::from_slice(&q_pol_json_raw.stdout)?;
        assert_eq!(q_pol_val["quarantined"].as_bool(), Some(true));
        assert!(
            q_pol_val.get("body").is_none(),
            "quarantined `doc policy-get --json --unsafe-raw` must omit `body`"
        );
    }

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
