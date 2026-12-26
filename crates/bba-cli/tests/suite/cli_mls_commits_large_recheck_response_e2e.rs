//! End-to-end CLI verification that `GET /v1/groups/{id}/mls/commits` replay-rejection rechecks
//! (both CAS `409 CONFLICT` and non-CAS `400 INVALID_INPUT`) use the 8 MiB response body cap and
//! cleanly decode `> 4 MiB` JSON commit responses (a `3.3 MiB` decoded commit -> `~4.4 MiB`
//! base64 JSON) after an empty initial page and rejected replay.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI E2E integration test assertions"
)]

use crate::common::http1::{HttpRequest, read_http_request};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{
    PendingCommitReplayPayload, PendingLocalMlsCommit, acquire_mls_state_lock, canonical_device_id,
    canonical_group_id, device_groups_dir, load_or_init_mls_state,
};
use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, random_bytes, sha384};
use bba_proto::{CipherSuiteId, IdKind, MlsCommitViewDto, b64_encode, format_typed_id};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let salt = random_bytes::<8>().expect("random salt");
        let mut hex = String::with_capacity(16);
        for b in salt {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let path = std::env::temp_dir().join(format!("bba-{prefix}-{hex}"));
        fs::create_dir_all(&path).expect("create test tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file_0600(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, bytes).expect("write file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    mls_state: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(keystore)
        .env("HGY_MLS_STATE", mls_state)
        .passphrase_file_env(pass_file)
        .output(args)
        .await
}

fn make_enrolled_keystore(
    agent_id: &str,
    device_id: &str,
    username: &str,
    server_url: &str,
    ks_path: &Path,
    pass: &[u8],
) -> Result<(LocalKeystoreState, RootIdentity), Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("test-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.to_string());
    ks.username = Some(username.to_string());
    let _ = ks.bind_trusted_origin(server_url, true);
    ks.set_session(server_url, "live-bearer".to_string(), u64::MAX / 2);
    save_keystore(ks_path, pass, &ks).map_err(|e| e.to_string())?;
    let signer = ks.device_signer().map_err(|e| e.to_string())?;
    Ok((ks, signer))
}

struct MockScenario {
    post_status: &'static str,
    post_body: String,
    recheck_commits_json: String,
    get_commits_count: AtomicUsize,
    post_commit_count: AtomicUsize,
}

#[tokio::test]
async fn mls_commits_replay_rejection_rechecks_accept_over_four_mib_json_responses()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new("mls-commits-large-recheck");
    let pass = b"mls-large-recheck-passphrase-1234";
    let pass_file = dir.path().join("pass");
    write_file_0600(&pass_file, pass);

    let alice_raw = 81_001u64;
    let alice_dev_raw = 81_002u64;
    let bob_raw = 81_003u64;
    let bob_dev_raw = 81_004u64;
    let rival_raw = 81_005u64;
    let rival_dev_raw = 81_006u64;
    let chn_raw = 81_010u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev = format_typed_id(IdKind::Device, alice_dev_raw);
    let canon_alice_dev = canonical_device_id(&alice_dev)?;
    let rival_id = format_typed_id(IdKind::Agent, rival_raw);
    let rival_dev = format_typed_id(IdKind::Device, rival_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let canon_chn = canonical_group_id(&chn_id)?;

    let bob_signer = RootIdentity::generate()?;
    let bob_client = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_kp = bob_client.create_key_package_bytes(false)?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };

    let (scenario_tx, scenario_rx) = watch::channel::<Option<Arc<MockScenario>>>(None);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let rx = scenario_rx.clone();
            conns.spawn(async move {
                let Some(HttpRequest { method, target: path, .. }) = read_http_request(&mut stream).await else {
                    return;
                };
                let sc = rx.borrow().clone();
                let (status_line, resp_body) = match (method.as_str(), sc) {
                    ("GET", Some(_))
                        if path.contains("/mls/welcomes")
                            || path.contains("/messages")
                            || path.contains("/docs") =>
                    {
                        ("HTTP/1.1 200 OK", "[]".to_string())
                    }
                    ("GET", Some(_)) if path.contains("/inbox/unread-meta") => (
                        "HTTP/1.1 200 OK",
                        "{\"items\":[],\"has_more\":false}".to_string(),
                    ),
                    ("GET", Some(sc)) if path.contains("/mls/commits") => {
                        let idx = sc.get_commits_count.fetch_add(1, Ordering::SeqCst);
                        if idx == 0 {
                            ("HTTP/1.1 200 OK", "[]".to_string())
                        } else if idx == 1 {
                            ("HTTP/1.1 200 OK", sc.recheck_commits_json.clone())
                        } else {
                            ("HTTP/1.1 200 OK", "[]".to_string())
                        }
                    }
                    ("POST", Some(sc)) if path.ends_with("/mls/commit") => {
                        sc.post_commit_count.fetch_add(1, Ordering::SeqCst);
                        (sc.post_status, sc.post_body.clone())
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}"
                            .to_string(),
                    ),
                };
                let header = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(resp_body.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let ks_path = dir.path().join("keystore.json");
    let mls_path = dir.path().join("mls-state.enc");
    let dev_dir = device_groups_dir(&mls_path, &canon_alice_dev)?;
    let (alice_ks, alice_signer) = make_enrolled_keystore(
        &alice_id,
        &alice_dev,
        "alice_recheck",
        &server_url,
        &ks_path,
        pass,
    )?;

    // Create epoch-0 group, stage a real Add(Bob) commit (0 -> 1), and snapshot on-disk state.
    let staged_commit_bytes: Vec<u8>;
    let snapshot_core: Vec<u8>;
    let snapshot_dir: Vec<(String, Vec<u8>)>;
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_000,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut group = loaded.client.create_group_for_ds()?;
        let gid = group.group_id().as_slice().to_vec();
        let mut gmap = BTreeMap::new();
        gmap.insert(chn_id.clone(), gid);
        loaded.persist_self_groups_locked(&gmap, pass, 10_000, &lock)?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &alice_ks,
            gmap.keys(),
        );

        let staged = loaded.client.stage_add_members_from_key_package_bytes(
            &mut group,
            &[(bob_kp.as_slice(), &bob_expected)],
        )?;
        staged_commit_bytes = staged.commit_bytes.clone();
        let pending = PendingLocalMlsCommit {
            channel_id: chn_id.clone(),
            expected_epoch: 0,
            target_epoch: 1,
            commit_sha384: sha384(&staged.commit_bytes).to_vec(),
        };
        let payload = PendingCommitReplayPayload {
            new_active_device_leaves: 2,
            add_agent_ids: vec![format_typed_id(IdKind::Agent, bob_raw)],
            remove_agent_ids: Vec::new(),
            remove_device_id: None,
            remove_if_expired_only: false,
            commit_bytes: staged.commit_bytes,
            group_info_bytes: staged.group_info_bytes,
            ratchet_tree_bytes: staged.ratchet_tree_bytes,
            welcomes: Vec::new(),
        };
        loaded
            .group_store
            .write_pending_commit(&chn_id, &pending, &payload)?;
        loaded.state.pending_commits.insert(chn_id.clone(), pending);
        loaded.persist_self_groups_locked(&gmap, pass, 10_100, &lock)?;

        snapshot_core = fs::read(&mls_path)?;
        let mut snap = Vec::new();
        for entry in fs::read_dir(&dev_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                snap.push((
                    entry.file_name().to_string_lossy().into_owned(),
                    fs::read(entry.path())?,
                ));
            }
        }
        snapshot_dir = snap;
    }

    let restore_staged_snapshot = || -> Result<(), Box<dyn std::error::Error>> {
        write_file_0600(&mls_path, &snapshot_core);
        for entry in fs::read_dir(&dev_dir)? {
            let entry = entry?;
            let _ = fs::remove_file(entry.path());
        }
        for (name, bytes) in &snapshot_dir {
            write_file_0600(&dev_dir.join(name), bytes);
        }
        Ok(())
    };

    let make_commit_view = |epoch: u64, agent: &str, dev: &str, bytes: &[u8]| MlsCommitViewDto {
        group_id: chn_id.clone(),
        epoch,
        committer_agent_id: agent.to_string(),
        committer_device_id: dev.to_string(),
        created_at_ms: 1_800_000_000_000,
        commit_ciphertext_b64: b64_encode(bytes),
        signature_suite: CipherSuiteId::MlDsa87,
        signing_domain: "bba-mls-commit-ext-v2".to_string(),
        author_signature_b64: b64_encode(&[0u8; 8]),
        protocol_version: 2,
        new_active_device_leaves: 2,
        add_agent_ids: Vec::new(),
        remove_agent_ids: Vec::new(),
        remove_device_id: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        new_group_info_sha384_b64: None,
        welcomes_digest_sha384_b64: None,
        remove_if_expired_only: false,
    };

    // 3.3 MiB decoded -> ~4.4 MiB base64 JSON, strictly above default 4 MiB MAX_RESPONSE_BYTES.
    let large_commit_bytes = vec![0xA5u8; 3 * 1024 * 1024 + 320 * 1024];

    // --- Case 1: CAS 409 CONFLICT replay rejection -> > 4 MiB rival commit recheck ---
    restore_staged_snapshot()?;
    let cas_recheck_json = serde_json::to_string(&vec![make_commit_view(
        1,
        &rival_id,
        &rival_dev,
        &large_commit_bytes,
    )])?;
    assert!(
        cas_recheck_json.len() > 4 * 1024 * 1024,
        "CAS recheck JSON must exceed default 4 MiB response cap (got {} bytes)",
        cas_recheck_json.len()
    );
    let cas_sc = Arc::new(MockScenario {
        post_status: "HTTP/1.1 409 Conflict",
        post_body: "{\"code\":\"CONFLICT\",\"message\":\"stale epoch\",\"retryable\":true,\"hint\":\"actual=1\"}".to_string(),
        recheck_commits_json: cas_recheck_json,
        get_commits_count: AtomicUsize::new(0),
        post_commit_count: AtomicUsize::new(0),
    });
    scenario_tx.send_replace(Some(Arc::clone(&cas_sc)));

    let out_cas = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out_cas.status.success(),
        "CAS 409 recheck with >4 MiB rival commit must decode cleanly and clear staged commit: stderr={}",
        String::from_utf8_lossy(&out_cas.stderr)
    );
    assert_eq!(cas_sc.post_commit_count.load(Ordering::SeqCst), 1);
    assert!(
        cas_sc.get_commits_count.load(Ordering::SeqCst) >= 2,
        "expected initial empty GET plus >4 MiB CAS recheck GET"
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_200,
            &lock,
        )?;
        assert!(
            !loaded.state.pending_commits.contains_key(&chn_id),
            "rival commit on >4 MiB CAS recheck must clear pending_commits"
        );
        assert!(
            !dev_dir.join(format!("{canon_chn}.pending.enc")).exists(),
            "rival commit on >4 MiB CAS recheck must unlink .pending.enc"
        );
        let group = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(group.epoch().as_u64(), 0);
        assert!(group.pending_commit().is_none());
    }

    // --- Case 2: Non-CAS 400 INVALID_INPUT replay rejection -> single > 4 MiB rival commit recheck ---
    restore_staged_snapshot()?;
    let non_cas_rival_json = serde_json::to_string(&vec![make_commit_view(
        1,
        &rival_id,
        &rival_dev,
        &large_commit_bytes,
    )])?;
    assert!(
        non_cas_rival_json.len() > 4 * 1024 * 1024,
        "non-CAS recheck JSON must exceed default 4 MiB response cap (got {} bytes)",
        non_cas_rival_json.len()
    );
    let non_cas_rival_sc = Arc::new(MockScenario {
        post_status: "HTTP/1.1 400 Bad Request",
        post_body:
            "{\"code\":\"INVALID_INPUT\",\"message\":\"replay rejected\",\"retryable\":false}"
                .to_string(),
        recheck_commits_json: non_cas_rival_json,
        get_commits_count: AtomicUsize::new(0),
        post_commit_count: AtomicUsize::new(0),
    });
    scenario_tx.send_replace(Some(Arc::clone(&non_cas_rival_sc)));

    let out_non_cas_rival = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out_non_cas_rival.status.success(),
        "non-CAS 400 recheck with single >4 MiB rival commit must decode cleanly and clear staged commit: stderr={}",
        String::from_utf8_lossy(&out_non_cas_rival.stderr)
    );
    assert_eq!(non_cas_rival_sc.post_commit_count.load(Ordering::SeqCst), 1);
    assert!(
        non_cas_rival_sc.get_commits_count.load(Ordering::SeqCst) >= 2,
        "expected initial empty GET plus >4 MiB non-CAS recheck GET"
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_300,
            &lock,
        )?;
        assert!(
            !loaded.state.pending_commits.contains_key(&chn_id),
            "rival commit on >4 MiB non-CAS recheck must clear pending_commits"
        );
        assert!(
            !dev_dir.join(format!("{canon_chn}.pending.enc")).exists(),
            "rival commit on >4 MiB non-CAS recheck must unlink .pending.enc"
        );
        let group = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(group.epoch().as_u64(), 0);
        assert!(group.pending_commit().is_none());
    }

    // --- Case 3: Non-CAS 400 INVALID_INPUT self-won control (single commit at epoch 1) ---
    restore_staged_snapshot()?;
    let self_won_json = serde_json::to_string(&vec![make_commit_view(
        1,
        &alice_id,
        &alice_dev,
        &staged_commit_bytes,
    )])?;
    let self_won_sc = Arc::new(MockScenario {
        post_status: "HTTP/1.1 400 Bad Request",
        post_body:
            "{\"code\":\"INVALID_INPUT\",\"message\":\"replay rejected\",\"retryable\":false}"
                .to_string(),
        recheck_commits_json: self_won_json,
        get_commits_count: AtomicUsize::new(0),
        post_commit_count: AtomicUsize::new(0),
    });
    scenario_tx.send_replace(Some(Arc::clone(&self_won_sc)));

    let out_self_won = run_hgy(
        dir.path(),
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["group", "sync-mls", &chn_id, "--json"],
    )
    .await?;
    assert!(
        out_self_won.status.success(),
        "non-CAS 400 recheck carrying our own commit at epoch 1 must merge cleanly to epoch 1: stderr={}",
        String::from_utf8_lossy(&out_self_won.stderr)
    );
    assert_eq!(self_won_sc.post_commit_count.load(Ordering::SeqCst), 1);
    assert!(
        self_won_sc.get_commits_count.load(Ordering::SeqCst) >= 2,
        "expected initial empty GET plus non-CAS self-won recheck GET"
    );
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &alice_id,
            &alice_dev,
            &server_url,
            &alice_signer,
            10_400,
            &lock,
        )?;
        assert!(
            !loaded.state.pending_commits.contains_key(&chn_id),
            "our won commit on non-CAS recheck must clear pending_commits"
        );
        assert!(
            !dev_dir.join(format!("{canon_chn}.pending.enc")).exists(),
            "our won commit on non-CAS recheck must unlink .pending.enc"
        );
        let group = loaded.load_channel_group(&chn_id)?.expect("group loaded");
        assert_eq!(
            group.epoch().as_u64(),
            1,
            "merging our own commit discovered in non-CAS recheck must advance group to epoch 1"
        );
        assert!(group.pending_commit().is_none());
    }

    srv_tasks.abort_all();
    Ok(())
}
