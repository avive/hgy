//! CLI verification of `hgy doc put --body-file <path>` (and `--file <path>` alias):
//! 1. `hgy doc put --help` advertises `--body-file` (and notes its `--file` alias).
//! 2. `--body-file <path>` and `--file <path>` read multi-line UTF-8 Markdown from a regular file,
//!    apply Stage-0 NFKC normalization, encrypt under the resolved living-doc AEAD key, and send
//!    the normalized plaintext inside `PUT /v1/groups/{id}/docs/{name}`.
//! 3. Outbound DLP secret refusal (`LOCAL_POLICY_BLOCKED`, exit 4), `[pre_send]` hook denial
//!    (`LOCAL_POLICY_BLOCKED`, exit 4), >64 KiB file refusal (`PAYLOAD_TOO_LARGE`, exit 4),
//!    post-NFKC >64 KiB expansion refusal (`PAYLOAD_TOO_LARGE`, exit 4), and invalid UTF-8 refusal
//!    (`PURE_TEXT_VIOLATION`, exit 4) all fail closed locally with zero HTTP requests.
//! 4. Mutual exclusion (`--body` + `--body-file` or `--file`), duplicate `--body-file`/`--file`,
//!    missing body source, and non-regular file targets (missing path, directory, symlink, Unix
//!    FIFO) all exit 2 (`INVALID_INPUT`) locally with zero HTTP requests and without blocking.

use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::{HgyRun, OFFLINE_SERVER};
use bba_crypto::{
    aes256_gcm_open, canonical_auth_challenge_bytes, living_doc_aead_aad, verify_ml_dsa_87,
};
use bba_proto::{
    AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, ErrorCode, IdKind, LivingDocViewDto, PutLivingDocRequestDto,
    b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> std::io::Result<Self> {
        temp_dir(label).map(Self)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn parse_stderr_error(stderr: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or("expected JSON error on stderr, got empty stderr")?;
    Ok(serde_json::from_str(line)?)
}

async fn write_json_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

struct MockDocPutServer {
    url: String,
    put_hits: Arc<AtomicUsize>,
    total_hits: Arc<AtomicUsize>,
    puts_rx: mpsc::Receiver<(String, PutLivingDocRequestDto)>,
    stop: Option<oneshot::Sender<()>>,
    tasks: JoinSet<()>,
}

impl MockDocPutServer {
    async fn spawn(agent_raw: u64, device_raw: u64, dev_sig_pk: Vec<u8>) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let put_hits = Arc::new(AtomicUsize::new(0));
        let total_hits = Arc::new(AtomicUsize::new(0));
        let (puts_tx, puts_rx) = mpsc::channel::<(String, PutLivingDocRequestDto)>(16);
        let put_hits_bg = Arc::clone(&put_hits);
        let total_hits_bg = Arc::clone(&total_hits);
        let agent_str = format_typed_id(IdKind::Agent, agent_raw);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut challenges: HashMap<String, [u8; 32]> = HashMap::new();
            let mut session_token: Option<String> = None;
            loop {
                let mut stream = tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => match accepted {
                        Ok((s, _)) => s,
                        Err(_) => break,
                    }
                };
                let Some(req) = read_http_request(&mut stream).await else {
                    continue;
                };
                let auth_hdr = req.header("authorization").map(str::to_string);
                let (method, target, body) = (req.method, req.target, req.body);
                total_hits_bg.fetch_add(1, Ordering::SeqCst);
                let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);

                if method == "POST" && path == "/v1/auth/challenge" {
                    let Ok(req) = serde_json::from_slice::<AuthChallengeRequestDto>(&body) else {
                        write_json_response(&mut stream, 400, "Bad Request", "{}").await;
                        continue;
                    };
                    let cid = format!("chl_docput_{}", challenges.len() + 1);
                    let mut nonce = [0u8; 32];
                    for (i, b) in nonce.iter_mut().enumerate() {
                        *b = (i as u8).wrapping_mul(13).wrapping_add(5);
                    }
                    challenges.insert(cid.clone(), nonce);
                    let resp = AuthChallengeResponseDto {
                        challenge_id: cid,
                        challenge_b64: b64_encode(&nonce),
                        expires_at_ms: 9_999_999_999_999,
                        agent_id: Some(req.agent_id),
                    };
                    if let Ok(s) = serde_json::to_string(&resp) {
                        write_json_response(&mut stream, 200, "OK", &s).await;
                    }
                    continue;
                }

                if method == "POST" && path == "/v1/auth/session" {
                    let Ok(req) = serde_json::from_slice::<AuthSessionRequestDto>(&body) else {
                        write_json_response(&mut stream, 400, "Bad Request", "{}").await;
                        continue;
                    };
                    let Some(nonce) = challenges.remove(&req.challenge_id) else {
                        write_json_response(&mut stream, 401, "Unauthorized", "{}").await;
                        continue;
                    };
                    let Ok(a_raw) = parse_typed_id(IdKind::Agent, &req.agent_id) else {
                        write_json_response(&mut stream, 400, "Bad Request", "{}").await;
                        continue;
                    };
                    let Ok(d_raw) = parse_typed_id(IdKind::Device, &req.device_id) else {
                        write_json_response(&mut stream, 400, "Bad Request", "{}").await;
                        continue;
                    };
                    let Ok(sig) = b64_decode(&req.device_signature_b64) else {
                        write_json_response(&mut stream, 401, "Unauthorized", "{}").await;
                        continue;
                    };
                    let sign_bytes = canonical_auth_challenge_bytes(
                        bba_crypto::PROTOCOL_VERSION,
                        req.signature_suite,
                        a_raw,
                        d_raw,
                        &req.challenge_id,
                        &nonce,
                    );
                    if a_raw != agent_raw
                        || d_raw != device_raw
                        || verify_ml_dsa_87(&dev_sig_pk, &sign_bytes, &sig).is_err()
                    {
                        write_json_response(&mut stream, 401, "Unauthorized", "{}").await;
                        continue;
                    }
                    let tok = "bbasess_doc_put_body_file_mock".to_string();
                    session_token = Some(tok.clone());
                    let resp = AuthSessionResponseDto {
                        session_token: tok,
                        expires_at_ms: 9_999_999_999_999,
                    };
                    if let Ok(s) = serde_json::to_string(&resp) {
                        write_json_response(&mut stream, 200, "OK", &s).await;
                    }
                    continue;
                }

                if method == "PUT"
                    && let Some(rest) = path.strip_prefix("/v1/groups/")
                    && let Some((grp_id, doc_name)) = rest.split_once("/docs/")
                {
                    let expected = session_token.as_ref().map(|t| format!("Bearer {t}"));
                    if expected.is_none() || auth_hdr != expected {
                        let err = serde_json::to_string(&bba_proto::ApiErrorBody::new(
                            ErrorCode::Unauthorized,
                            "unauthorized",
                        ))
                        .unwrap_or_default();
                        write_json_response(&mut stream, 401, "Unauthorized", &err).await;
                        continue;
                    }
                    let Ok(req) = serde_json::from_slice::<PutLivingDocRequestDto>(&body) else {
                        write_json_response(&mut stream, 400, "Bad Request", "{}").await;
                        continue;
                    };
                    put_hits_bg.fetch_add(1, Ordering::SeqCst);
                    let next_version = req.expected_version.saturating_add(1);
                    let view = LivingDocViewDto {
                        group_id: grp_id.to_string(),
                        doc_name: doc_name.to_string(),
                        version: next_version,
                        policy_version: req.policy_version,
                        mls_epoch: req.mls_epoch,
                        author_agent_id: agent_str.clone(),
                        is_rollback_to: None,
                        created_at_ms: 1_770_000_000_000,
                        nonce_b64: req.nonce_b64.clone(),
                        ciphertext_b64: req.ciphertext_b64.clone(),
                        author_signature_b64: req.author_signature_b64.clone(),
                        policy: None,
                        access: None,
                    };
                    let _ = puts_tx.try_send((path.to_string(), req));
                    if let Ok(s) = serde_json::to_string(&view) {
                        write_json_response(&mut stream, 200, "OK", &s).await;
                    }
                    continue;
                }

                write_json_response(&mut stream, 404, "Not Found", "{}").await;
            }
        });
        Ok(Self {
            url: format!("http://{addr}"),
            put_hits,
            total_hits,
            puts_rx,
            stop: Some(stop_tx),
            tasks,
        })
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        while self.tasks.join_next().await.is_some() {}
    }
}

fn decrypt_captured_put(
    key: &[u8; 32],
    channel_raw: u64,
    doc_name: &str,
    version: u64,
    req: &PutLivingDocRequestDto,
) -> Result<String, Box<dyn std::error::Error>> {
    let nonce_vec = b64_decode(&req.nonce_b64)?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "expected 12-byte AES-GCM nonce")?;
    let ct = b64_decode(&req.ciphertext_b64)?;
    let aad = living_doc_aead_aad(channel_raw, doc_name, version, req.mls_epoch);
    let plain = aes256_gcm_open(key, &nonce, &aad, &ct)?;
    Ok(String::from_utf8(plain)?)
}

#[tokio::test]
async fn cli_doc_put_body_file() -> TestResult {
    let dir = TempDir::new("e2e")?;
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, b"test-doc-body-file-passphrase\n", 0o600)?;
    let ks_path = dir.path().join("ks.json");
    let key_bytes = [0x42u8; 32];
    let key_file = dir.path().join("doc.key");
    write_mode(
        &key_file,
        format!("{}\n", "42".repeat(32)).as_bytes(),
        0o600,
    )?;

    let channel_raw = 550_001u64;
    let group_id = format_typed_id(IdKind::Channel, channel_raw);
    let hgy_offline = HgyRun::new(dir.path())
        .env("PATH", "/usr/bin:/bin")
        .server_env(OFFLINE_SERVER)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);

    // 1. `hgy doc put --help` documents `--body-file` and its `--file` alias.
    let help_out = hgy_offline.output(&["doc", "put", "--help"]).await?;
    assert!(help_out.status.success());
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_txt.contains("--body-file") && help_txt.contains("--file"),
        "doc put --help must document --body-file and --file:\n{help_txt}"
    );

    // Seed an authenticated keystore against our local mock server.
    let init_out = hgy_offline
        .output(&["init", "--label", "doc-put-dev", "--json"])
        .await?;
    assert_eq!(init_out.status.code(), Some(0));
    let init_json: Value = serde_json::from_slice(&init_out.stdout)?;
    let dev_sig_pk = b64_decode(
        init_json["device_signing_pubkey_b64"]
            .as_str()
            .ok_or("missing device_signing_pubkey_b64")?,
    )?;
    let agent_raw = 750_001u64;
    let dev_raw = 850_001u64;
    let agent_str = format_typed_id(IdKind::Agent, agent_raw);
    let dev_str = format_typed_id(IdKind::Device, dev_raw);

    let mut mock = MockDocPutServer::spawn(agent_raw, dev_raw, dev_sig_pk).await?;
    let hgy = HgyRun::new(dir.path())
        .env("PATH", "/usr/bin:/bin")
        .server_env(&mock.url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);
    let bind_out = hgy
        .output(&[
            "device", "bind", "--agent", &agent_str, "--device", &dev_str,
        ])
        .await?;
    assert_eq!(bind_out.status.code(), Some(0));

    // 2. Happy path: `--body-file <path>` reads multi-line UTF-8 Markdown, applies NFKC, and
    //    encrypts the normalized bytes into `PUT /v1/groups/{id}/docs/plan.md`.
    let md_v1 = dir.path().join("plan-v1.md");
    std::fs::write(
        &md_v1,
        "# Plan ＡＢＣ\r\n\r\n- step 1\r\n- step 2 with `backticks` and \"quotes\"\r\n",
    )?;
    let key_arg = key_file.to_string_lossy().into_owned();
    let v1_arg = md_v1.to_string_lossy().into_owned();
    let out_v1 = hgy
        .output(&[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            "plan.md",
            "--key-file",
            &key_arg,
            "--body-file",
            &v1_arg,
            "--json",
        ])
        .await?;
    assert!(
        out_v1.status.success(),
        "doc put --body-file failed: {}",
        String::from_utf8_lossy(&out_v1.stderr)
    );
    let v1_json: Value = serde_json::from_slice(&out_v1.stdout)?;
    assert_eq!(v1_json["version"], 1);
    {
        let (put_path, put_req) = mock
            .puts_rx
            .try_recv()
            .map_err(|_| "missing captured PUT for plan.md v1")?;
        assert_eq!(put_path, format!("/v1/groups/{group_id}/docs/plan.md"));
        let plain = decrypt_captured_put(&key_bytes, channel_raw, "plan.md", 1, &put_req)?;
        assert_eq!(
            plain,
            "# Plan ABC\r\n\r\n- step 1\r\n- step 2 with `backticks` and \"quotes\"\r\n"
        );
    }

    // 3. Happy path: `--file <path>` alias reads UTF-8 Markdown for version 2.
    let md_v2 = dir.path().join("plan-v2.md");
    std::fs::write(&md_v2, "# Plan v2\n\nUpdated via --file alias.\n")?;
    let v2_arg = md_v2.to_string_lossy().into_owned();
    let out_v2 = hgy
        .output(&[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            "plan.md",
            "--key-file",
            &key_arg,
            "--file",
            &v2_arg,
            "--expected-version",
            "1",
            "--json",
        ])
        .await?;
    assert!(
        out_v2.status.success(),
        "doc put --file failed: {}",
        String::from_utf8_lossy(&out_v2.stderr)
    );
    let v2_json: Value = serde_json::from_slice(&out_v2.stdout)?;
    assert_eq!(v2_json["version"], 2);
    {
        let (put_path, put_req) = mock
            .puts_rx
            .try_recv()
            .map_err(|_| "missing captured PUT for plan.md v2")?;
        assert_eq!(put_path, format!("/v1/groups/{group_id}/docs/plan.md"));
        let plain = decrypt_captured_put(&key_bytes, channel_raw, "plan.md", 2, &put_req)?;
        assert_eq!(plain, "# Plan v2\n\nUpdated via --file alias.\n");
    }

    // Record current HTTP hit count: EVERY negative check below MUST fail locally with zero HTTP.
    let hits_before_negatives = mock.total_hits.load(Ordering::SeqCst);
    let puts_before_negatives = mock.put_hits.load(Ordering::SeqCst);

    // 4. Local secret refusal (DLP): file containing a secret token exits 4 LOCAL_POLICY_BLOCKED.
    let secret_md = dir.path().join("secret.md");
    std::fs::write(
        &secret_md,
        "token = ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n",
    )?;
    let secret_arg = secret_md.to_string_lossy().into_owned();
    let out_dlp = hgy
        .output(&[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            "plan.md",
            "--key-file",
            &key_arg,
            "--body-file",
            &secret_arg,
        ])
        .await?;
    assert_eq!(out_dlp.status.code(), Some(4));
    assert_eq!(
        parse_stderr_error(&out_dlp.stderr)?["code"],
        "LOCAL_POLICY_BLOCKED"
    );

    // 5. `[pre_send]` hook still runs on the file-loaded body and can deny with exit 4.
    let deny_hooks = dir.path().join("deny-hooks.toml");
    write_mode(
        &deny_hooks,
        b"[pre_send]\ncommand = [\"/usr/bin/false\"]\n",
        0o600,
    )?;
    let deny_hooks_arg = deny_hooks.to_string_lossy().into_owned();
    let out_hook = hgy
        .output(&[
            "--hooks-config",
            &deny_hooks_arg,
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            "plan.md",
            "--key-file",
            &key_arg,
            "--body-file",
            &v1_arg,
        ])
        .await?;
    assert_eq!(out_hook.status.code(), Some(4));
    assert_eq!(
        parse_stderr_error(&out_hook.stderr)?["code"],
        "LOCAL_POLICY_BLOCKED"
    );

    // 6. Size and UTF-8 bounds: >64 KiB file, post-NFKC >64 KiB expansion, and invalid UTF-8.
    let too_big = dir.path().join("too-big.md");
    std::fs::write(&too_big, vec![b'a'; 65_537])?;
    let too_big_arg = too_big.to_string_lossy().into_owned();
    let out_big = hgy
        .output(&[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            "plan.md",
            "--key-file",
            &key_arg,
            "--body-file",
            &too_big_arg,
        ])
        .await?;
    assert_eq!(out_big.status.code(), Some(4));
    assert_eq!(
        parse_stderr_error(&out_big.stderr)?["code"],
        "PAYLOAD_TOO_LARGE"
    );

    let nfkc_bomb = dir.path().join("nfkc-expand.md");
    // U+FDFA is 3 UTF-8 bytes on disk (~9 KiB total) and expands to 33 UTF-8 bytes under NFKC (~99 KiB).
    std::fs::write(&nfkc_bomb, "\u{FDFA}".repeat(3_000))?;
    let nfkc_arg = nfkc_bomb.to_string_lossy().into_owned();
    let out_nfkc = hgy
        .output(&[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            "plan.md",
            "--key-file",
            &key_arg,
            "--body-file",
            &nfkc_arg,
        ])
        .await?;
    assert_eq!(out_nfkc.status.code(), Some(4));
    assert_eq!(
        parse_stderr_error(&out_nfkc.stderr)?["code"],
        "PAYLOAD_TOO_LARGE"
    );

    let bad_utf8 = dir.path().join("bad-utf8.md");
    std::fs::write(&bad_utf8, [0xffu8, 0xfe, 0x80, 0x81])?;
    let bad_utf8_arg = bad_utf8.to_string_lossy().into_owned();
    let out_utf8 = hgy
        .output(&[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            "plan.md",
            "--key-file",
            &key_arg,
            "--body-file",
            &bad_utf8_arg,
        ])
        .await?;
    assert_eq!(out_utf8.status.code(), Some(4));
    assert_eq!(
        parse_stderr_error(&out_utf8.stderr)?["code"],
        "PURE_TEXT_VIOLATION"
    );

    // 7. Mutual exclusion, duplicate flags, and missing body source all exit 2 `INVALID_INPUT`.
    let invalid_flag_cases: &[(&str, &[&str])] = &[
        (
            "body + body-file",
            &[
                "doc",
                "put",
                "--group",
                &group_id,
                "--name",
                "plan.md",
                "--body",
                "inline",
                "--body-file",
                &v1_arg,
            ],
        ),
        (
            "body + file alias",
            &[
                "doc", "put", "--group", &group_id, "--name", "plan.md", "--body", "inline",
                "--file", &v1_arg,
            ],
        ),
        (
            "duplicate --body-file",
            &[
                "doc",
                "put",
                "--group",
                &group_id,
                "--name",
                "plan.md",
                "--body-file",
                &v1_arg,
                "--body-file",
                &v2_arg,
            ],
        ),
        (
            "--body-file + --file",
            &[
                "doc",
                "put",
                "--group",
                &group_id,
                "--name",
                "plan.md",
                "--body-file",
                &v1_arg,
                "--file",
                &v2_arg,
            ],
        ),
        (
            "neither --body nor --body-file",
            &["doc", "put", "--group", &group_id, "--name", "plan.md"],
        ),
    ];
    for (label, argv) in invalid_flag_cases {
        let out = hgy.output(argv).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "case `{label}` must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_error(&out.stderr)?;
        assert_eq!(err["code"], "INVALID_INPUT", "case `{label}`: {err}");
        if *label == "neither --body nor --body-file" {
            assert!(
                err["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("--body-file")),
                "missing-body error must mention --body-file: {err}"
            );
        }
    }

    // 8. Non-regular file targets: missing path, directory, symlink, and Unix FIFO all exit 2
    //    `INVALID_INPUT` locally without hanging.
    let missing_path = dir.path().join("does-not-exist.md");
    let sub_dir = dir.path().join("a-dir");
    std::fs::create_dir_all(&sub_dir)?;
    let mut non_regular_paths: Vec<(&str, PathBuf)> =
        vec![("missing file", missing_path), ("directory", sub_dir)];
    #[cfg(unix)]
    {
        let link_path = dir.path().join("symlink.md");
        std::os::unix::fs::symlink(&md_v1, &link_path)?;
        non_regular_paths.push(("symlink", link_path));

        let fifo_path = dir.path().join("named-pipe.md");
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()?;
        assert!(mkfifo_status.success(), "mkfifo failed");
        non_regular_paths.push(("fifo", fifo_path));
    }
    for (label, target) in non_regular_paths {
        let target_arg = target.to_string_lossy().into_owned();
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            hgy.output(&[
                "doc",
                "put",
                "--group",
                &group_id,
                "--name",
                "plan.md",
                "--key-file",
                &key_arg,
                "--body-file",
                &target_arg,
            ]),
        )
        .await
        .map_err(|_| format!("`hgy doc put --body-file` hung on {label}"))??;
        assert_eq!(
            out.status.code(),
            Some(2),
            "non-regular target `{label}` must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_error(&out.stderr)?;
        assert_eq!(err["code"], "INVALID_INPUT", "target `{label}`: {err}");
    }

    assert_eq!(
        mock.total_hits.load(Ordering::SeqCst),
        hits_before_negatives,
        "local validation/DLP/file-check refusals must not make any HTTP request"
    );
    assert_eq!(mock.put_hits.load(Ordering::SeqCst), puts_before_negatives);

    mock.shutdown().await;
    Ok(())
}
