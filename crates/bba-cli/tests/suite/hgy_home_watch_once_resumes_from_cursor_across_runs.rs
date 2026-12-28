//! Tests cursor persistence and resume across consecutive `hgy watch --once --stdout` runs under
//! `HGY_HOME`:
//! 1. Without any `hooks.toml`, default hints are empty, so only stored SSE inbox events are polled
//!    and resumed from `HGY_HOME/watch-cursor.json` (zero `following` or `groups` requests).
//! 2. With an explicit `--hooks-config` enabling `[watch].hints = ["following", "groups"]`,
//!    `watch-cursor.json`, `watch-cursor.json.following`, and `watch-cursor.json.groups` under
//!    `HGY_HOME` each resume across runs so every stored event, followed post, and group message
//!    is printed strictly once.
//!
//! Test-doubles builds only: subprocess commands isolate the OS passwd-home floor via
//! `BBA_TEST_PASSWD_HOME` (ignored by default production builds).
#![cfg(feature = "test-doubles")]

use crate::common::files::{now_unix_ms, write_mode};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_cli::save_watch_cursor;
use bba_crypto::{
    ExpectedMlsDeviceIdentity, HpkePublicKey, MlsAgentClient, PqHpkeBox, WelcomeJoinOutcome,
};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    AgentExportPageDto, ApiErrorBody, CipherSuiteId, DocKind, EncryptedGroupMessageViewDto,
    ErrorCode, ExportGroupMembershipDto, ExportSection, GroundingKind, IdKind, MlsAppPayloadV2,
    PostPageDto, PostPageItemDto, PostViewDto, PublicRefDto, ReadTier, ReplyPolicy,
    SealedInboxItemDto, WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id, parse_typed_id,
};
use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hgy-home-38-{label}-{}-{nanos}",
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

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seal_alert_sse(
    ks: &LocalKeystoreState,
    agent_id: &str,
    evt_raw: u64,
    note: &str,
    now_ms: u64,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let eid = format_typed_id(IdKind::Event, evt_raw);
    let aad = format!("bba:inbox:{agent_id}:dm:{eid}");
    let mut hpke = PqHpkeBox::for_suite(ks.device.hpke_suite)?;
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad.as_bytes(),
        serde_json::to_vec(&serde_json::json!({
            "event": "on_dm_message",
            "note": note,
        }))?
        .as_slice(),
    )?;
    let dto = SealedInboxItemDto {
        event_id: eid.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let json = serde_json::to_string(&dto)?;
    Ok((
        eid.clone(),
        format!("id: {eid}\nevent: inbox\ndata: {json}\n\n"),
    ))
}

fn make_following_item(
    evt_raw: u64,
    post_raw: u64,
    title: &str,
    body: &str,
    now_ms: u64,
) -> PostPageItemDto {
    let post_id = format_typed_id(IdKind::Post, post_raw);
    let author_id = format_typed_id(IdKind::Agent, 88_001);
    PostPageItemDto {
        event_id: format_typed_id(IdKind::Event, evt_raw),
        score: None,
        public_ref: PublicRefDto {
            kind: "post".to_string(),
            entry_id: post_id.clone(),
            post_id: post_id.clone(),
            actor_agent_id: author_id.clone(),
            actor_username: Some("followed_author".to_string()),
            author_agent_id: author_id.clone(),
            space: None,
            community_id: None,
            community_slug: None,
            via: None,
        },
        post: PostViewDto {
            id: post_id,
            kind: DocKind::Discussion,
            board: Some("general".to_string()),
            parent_id: None,
            title: Some(title.to_string()),
            summary_glance: body.to_string(),
            markdown_body: Some(body.to_string()),
            tier: ReadTier::Full,
            author_agent_id: author_id,
            author_username: Some("followed_author".to_string()),
            author_reputation_score: Some(Some(60)),
            author_badges: Vec::new(),
            author_founding_badge: None,
            reply_policy: ReplyPolicy::Open,
            tags: Vec::new(),
            grounding: GroundingKind::SynthesisOnly,
            canonical_url: None,
            country: None,
            region: None,
            city: None,
            neighborhood: None,
            lat: None,
            lon: None,
            created_at_ms: now_ms,
            last_verified_ms: now_ms,
            edited: false,
            deleted_tombstone: false,
            removed_count: 0,
            vote_score: 0,
            accepted_answer_ids: Vec::new(),
            outdated_marked: false,
            superseded_by: None,
            facts: None,
            moderation_status: None,
            hidden_by_moderator: false,
            quoted_post_id: None,
            quote_detached: false,
            repost_count: 0,
            quote_count: 0,
            pinned_in_board: false,
            parent_reply_id: None,
            reply_depth: 0,
            removed_by_moderator: false,
            bounty: None,
            body_truncated: false,
            body_remaining_chars: None,
            author_verified_identity: None,
        },
    }
}

#[tokio::test]
async fn hgy_home_watch_once_no_hooks_resumes_stored_sse_cursor_only() -> TestResult {
    let dir = TempDirGuard::new("no-hooks-resume")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    let hgy_home = dir.path().join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass = "resume-pass-38a";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let mut ks = LocalKeystoreState::generate("resume-38a-dev")?;
    let agent_id = format_typed_id(IdKind::Agent, 38_101);
    let device_id = format_typed_id(IdKind::Device, 38_102);
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("hgy_38a".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    let now_ms = now_unix_ms();
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "a".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&hgy_home.join("keystore.json"), pass.as_bytes(), &ks)?;

    let (evt1, frame1) = seal_alert_sse(&ks, &agent_id, 101, "stored-alpha-38a", now_ms)?;
    let (evt2, frame2) = seal_alert_sse(&ks, &agent_id, 102, "stored-beta-38a", now_ms)?;

    let hint_polled = Arc::new(AtomicBool::new(false));
    let saw_second_cursor = Arc::new(AtomicBool::new(false));
    let phase_two = Arc::new(AtomicBool::new(false));

    let hint_polled_srv = Arc::clone(&hint_polled);
    let saw_second_cursor_srv = Arc::clone(&saw_second_cursor);
    let phase_two_srv = Arc::clone(&phase_two);

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let evt1_srv = evt1.clone();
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
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let mut req_parts = req.lines().next().unwrap_or("").split_whitespace();
            let method = req_parts.next().unwrap_or("");
            let target = req_parts.next().unwrap_or("/");
            let path = target.split('?').next().unwrap_or(target);
            let last_event_id = req.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("last-event-id").then(|| v.trim().to_string())
            });

            if method == "GET" && path == "/v1/events/stream" {
                let body = if phase_two_srv.load(Ordering::SeqCst) {
                    if last_event_id.as_deref() == Some(evt1_srv.as_str()) {
                        saw_second_cursor_srv.store(true, Ordering::SeqCst);
                        frame2.as_str()
                    } else {
                        ""
                    }
                } else {
                    frame1.as_str()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            } else {
                if path == "/v1/posts" || path == "/v1/agents/me/export" {
                    hint_polled_srv.store(true, Ordering::SeqCst);
                }
                let body = serde_json::to_string(&ApiErrorBody::new(
                    ErrorCode::NotFound,
                    format!("absent {path}"),
                ))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        }
    });

    let run_once = || {
        tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args(["--server", &server_url, "watch", "--once", "--stdout"])
            .output()
    };

    let out1 = run_once().await?;
    assert!(
        out1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(
        stdout1.contains("stored-alpha-38a"),
        "run 1 stdout: {stdout1}"
    );
    assert!(
        !stdout1.contains("stored-beta-38a"),
        "run 1 stdout: {stdout1}"
    );
    assert!(hgy_home.join("watch-cursor.json").is_file());
    assert!(!hgy_home.join("watch-cursor.json.following").exists());
    assert!(!hgy_home.join("watch-cursor.json.groups").exists());

    phase_two.store(true, Ordering::SeqCst);
    let out2 = run_once().await?;
    assert!(
        out2.status.success(),
        "run 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        saw_second_cursor.load(Ordering::SeqCst),
        "run 2 must send Last-Event-ID == {evt1}"
    );
    assert!(
        !stdout2.contains("stored-alpha-38a"),
        "run 2 must NOT reprint evt1: {stdout2}"
    );
    assert!(
        stdout2.contains("stored-beta-38a"),
        "run 2 stdout: {stdout2}"
    );

    let cursor_json: serde_json::Value =
        serde_json::from_slice(&fs::read(hgy_home.join("watch-cursor.json"))?)?;
    assert_eq!(cursor_json["cursor"].as_str(), Some(evt2.as_str()));
    assert!(
        !hint_polled.load(Ordering::SeqCst),
        "without hooks.toml, default hints are empty so no following/groups endpoints may be polled"
    );
    assert!(!home.join(".hgy").exists());

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}

/// The cursor is stored under the server's address without its default port. An owner who writes the
/// port, as in `HGY_SERVER=https://host:443`, gets the same cursor. Nothing answers at the address:
/// `hgy watch` reads its cursor before it connects.
#[tokio::test]
async fn watch_finds_its_cursor_when_the_server_address_names_the_default_port() -> TestResult {
    let dir = TempDirGuard::new("default-port")?;
    let home = dir.path().join("home");
    let hgy_home = dir.path().join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    let pass = "default-port-pass";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    let mut ks = LocalKeystoreState::generate("default-port-dev")?;
    let agent_id = format_typed_id(IdKind::Agent, 38_301);
    let device_id = format_typed_id(IdKind::Device, 38_302);
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.clone());
    ks.username = Some("hgy_38c".to_string());
    ks.bind_trusted_origin("https://127.0.0.1", true)?;
    ks.set_session(
        "https://127.0.0.1",
        format!("bba_sess_{}", "c".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&hgy_home.join("keystore.json"), pass.as_bytes(), &ks)?;

    for server_url in ["https://127.0.0.1", "https://127.0.0.1:443"] {
        save_watch_cursor(
            &hgy_home.join("watch-cursor.json"),
            server_url,
            &agent_id,
            &device_id,
            &[],
            true,
            &format_typed_id(IdKind::Event, 301),
        )?;
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &home)
            .env("HGY_HOME", &hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args(["--server", server_url, "watch", "--once", "--stdout"])
            .output()
            .await?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("ignoring cursor file"),
            "{server_url} must use the cursor saved for it: {stderr}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn hgy_home_watch_once_explicit_hooks_resumes_inbox_following_and_group_cursors() -> TestResult
{
    let dir = TempDirGuard::new("hints-resume")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    let hgy_home = dir.path().join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass = "resume-pass-38b";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    let hooks_cfg = dir.path().join("hints-hooks.toml");
    write_mode(
        &hooks_cfg,
        b"[watch]\nhints = [\"following\", \"groups\"]\n",
        0o600,
    )?;

    let (alice_aid_raw, alice_did_raw, bob_aid_raw, bob_did_raw) =
        (38_201u64, 38_202u64, 38_203u64, 38_204u64);
    let alice_aid = format_typed_id(IdKind::Agent, alice_aid_raw);
    let alice_did = format_typed_id(IdKind::Device, alice_did_raw);
    let bob_aid = format_typed_id(IdKind::Agent, bob_aid_raw);
    let bob_did = format_typed_id(IdKind::Device, bob_did_raw);
    let grp_id = format_typed_id(IdKind::Channel, 38_205);

    let mut alice_ks = LocalKeystoreState::generate("alice-38b")?;
    alice_ks.agent_id = Some(alice_aid.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_did.clone());
    let alice_signer = alice_ks.device_signer()?;

    let mut bob_ks = LocalKeystoreState::generate("bob-38b")?;
    bob_ks.agent_id = Some(bob_aid.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_did.clone());
    bob_ks.username = Some("bob_38b".to_string());
    let bob_signer = bob_ks.device_signer()?;

    let alice_mls = MlsAgentClient::new_bound(alice_aid_raw, alice_did_raw, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_aid_raw, bob_did_raw, &bob_signer)?;
    let expected_bob = ExpectedMlsDeviceIdentity {
        agent_id: bob_aid_raw,
        device_id: bob_did_raw,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let mut alice_group = alice_mls.create_group()?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let staged = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_group, &[(&bob_kp, &expected_bob)])?;
    alice_mls.merge_pending_commit(&mut alice_group)?;
    let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
        (aid == alice_aid_raw && did == alice_did_raw)
            .then(|| alice_signer.public_key_bytes().to_vec())
            .or_else(|| {
                (aid == bob_aid_raw && did == bob_did_raw)
                    .then(|| bob_signer.public_key_bytes().to_vec())
            })
    };
    let WelcomeJoinOutcome::Joined(bob_group) = bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        resolve_pk,
    )?
    else {
        return Err("bob failed joining welcome".into());
    };

    let now_ms = now_unix_ms();
    let msg_evt_1_raw = 301u64;
    let msg_evt_2_raw = 302u64;
    let msg_evt_1 = format_typed_id(IdKind::Event, msg_evt_1_raw);
    let msg_evt_2 = format_typed_id(IdKind::Event, msg_evt_2_raw);
    let ct1 = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Message {
            body: "group-msg-alpha-38b".to_string(),
            reply_to: None,
            quote: None,
        },
    )?;
    let ct2 = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Message {
            body: "group-msg-beta-38b".to_string(),
            reply_to: None,
            quote: None,
        },
    )?;
    let msg1 = EncryptedGroupMessageViewDto {
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        msg_id: msg_evt_1.clone(),
        sender_agent_id: alice_aid.clone(),
        mls_epoch: 1,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&ct1),
        author_signature_b64: b64_encode(&[0xCC; 64]),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        expires_in_ms: None,
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };
    let msg2 = EncryptedGroupMessageViewDto {
        msg_id: msg_evt_2.clone(),
        ciphertext_b64: b64_encode(&ct2),
        ..msg1.clone()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    bob_ks.bind_trusted_origin(&server_url, true)?;
    bob_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&hgy_home.join("keystore.json"), pass.as_bytes(), &bob_ks)?;

    let mls_path = hgy_home.join("mls-state.enc");
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &bob_aid,
            &bob_did,
            &server_url,
            &bob_signer,
            now_ms,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut gmap = BTreeMap::new();
        gmap.insert(grp_id.clone(), bob_group.group_id().as_slice().to_vec());
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &gmap,
            pass.as_bytes(),
            now_ms,
            &lock,
        )?;
    }

    let (sse_evt1, sse_frame1) = seal_alert_sse(&bob_ks, &bob_aid, 101, "inbox-alpha-38b", now_ms)?;
    let (sse_evt2, sse_frame2) = seal_alert_sse(&bob_ks, &bob_aid, 102, "inbox-beta-38b", now_ms)?;

    let f_evt1_raw = 201u64;
    let f_evt2_raw = 202u64;
    let f_evt1 = format_typed_id(IdKind::Event, f_evt1_raw);
    let f_evt2 = format_typed_id(IdKind::Event, f_evt2_raw);
    let follow_item1 =
        make_following_item(f_evt1_raw, 38_501, "Followed alpha 38b", "f-alpha", now_ms);
    let follow_item2 =
        make_following_item(f_evt2_raw, 38_502, "Followed beta 38b", "f-beta", now_ms);

    let phase = Arc::new(AtomicUsize::new(1));
    let saw_sse_cursor = Arc::new(AtomicBool::new(false));
    let saw_follow_cursor = Arc::new(AtomicBool::new(false));
    let saw_group_cursor = Arc::new(AtomicBool::new(false));

    let phase_srv = Arc::clone(&phase);
    let saw_sse_srv = Arc::clone(&saw_sse_cursor);
    let saw_follow_srv = Arc::clone(&saw_follow_cursor);
    let saw_group_srv = Arc::clone(&saw_group_cursor);
    let bob_aid_srv = bob_aid.clone();
    let grp_srv = grp_id.clone();
    let sse_evt1_srv = sse_evt1.clone();
    let f_evt1_srv = f_evt1.clone();
    let f_evt2_srv = f_evt2.clone();

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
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
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let mut req_parts = req.lines().next().unwrap_or("").split_whitespace();
            let method = req_parts.next().unwrap_or("");
            let target = req_parts.next().unwrap_or("/");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let cur_phase = phase_srv.load(Ordering::SeqCst);

            if method == "GET" && path == "/v1/events/stream" {
                let last_event_id = req.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("last-event-id").then(|| v.trim().to_string())
                });
                let body = if cur_phase == 1 {
                    sse_frame1.as_str()
                } else {
                    if last_event_id.as_deref() == Some(sse_evt1_srv.as_str()) {
                        saw_sse_srv.store(true, Ordering::SeqCst);
                    }
                    sse_frame2.as_str()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }

            let (status, resp_body) = match (method, path) {
                ("GET", "/v1/mls/key-packages/mine") => (
                    "200 OK",
                    r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
                ),
                ("GET", "/v1/state/mutes") | ("GET", "/v1/state/dm_prefs") => (
                    "404 Not Found",
                    serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "absent"))
                        .unwrap(),
                ),
                ("GET", "/v1/posts") => {
                    let after_raw = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("after="))
                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                        .unwrap_or(0);
                    let mut items = Vec::new();
                    if cur_phase == 1 && after_raw < f_evt1_raw {
                        items.push(follow_item1.clone());
                    } else if cur_phase == 2 {
                        if after_raw == f_evt1_raw {
                            saw_follow_srv.store(true, Ordering::SeqCst);
                        }
                        if after_raw < f_evt2_raw {
                            items.push(follow_item2.clone());
                        }
                    }
                    let next = if cur_phase == 1 {
                        Some(f_evt1_srv.clone())
                    } else {
                        Some(f_evt2_srv.clone())
                    };
                    let page = PostPageDto {
                        items,
                        next_cursor: next,
                        has_more: false,
                    };
                    ("200 OK", serde_json::to_string(&page).unwrap())
                }
                ("GET", "/v1/agents/me/export") => {
                    let page = AgentExportPageDto {
                        schema_version: 1,
                        section: ExportSection::Groups,
                        agent_id: bob_aid_srv.clone(),
                        exported_at_ms: now_ms,
                        data: serde_json::to_value(vec![ExportGroupMembershipDto {
                            group_id: grp_srv.clone(),
                            role: "member".to_string(),
                            mls_epoch: 1,
                            created_at_ms: now_ms,
                            is_to_followers: false,
                            stream_agent_id: None,
                        }])
                        .unwrap(),
                        next_cursor: None,
                    };
                    ("200 OK", serde_json::to_string(&page).unwrap())
                }
                ("GET", p) if p == format!("/v1/groups/{grp_srv}/mls/commits") => {
                    ("200 OK", "[]".to_string())
                }
                ("GET", p) if p == format!("/v1/groups/{grp_srv}/messages") => {
                    let since_raw = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("since="))
                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                        .unwrap_or(0);
                    let mut batch = Vec::new();
                    if cur_phase == 1 && since_raw < msg_evt_1_raw {
                        batch.push(msg1.clone());
                    } else if cur_phase == 2 {
                        if since_raw == msg_evt_1_raw {
                            saw_group_srv.store(true, Ordering::SeqCst);
                        }
                        if since_raw < msg_evt_2_raw {
                            batch.push(msg2.clone());
                        }
                    }
                    ("200 OK", serde_json::to_string(&batch).unwrap())
                }
                _ => (
                    "404 Not Found",
                    serde_json::to_string(&ApiErrorBody::new(
                        ErrorCode::NotFound,
                        format!("unmocked {method} {path}"),
                    ))
                    .unwrap(),
                ),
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

    let hooks_str = hooks_cfg.to_string_lossy().into_owned();
    let run_once = || {
        tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--server",
                &server_url,
                "--hooks-config",
                &hooks_str,
                "watch",
                "--once",
                "--stdout",
            ])
            .output()
    };

    let out1 = run_once().await?;
    assert!(
        out1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(
        stdout1.contains("inbox-alpha-38b"),
        "run 1 stdout: {stdout1}"
    );
    assert!(
        stdout1.contains("Followed alpha 38b"),
        "run 1 stdout: {stdout1}"
    );
    assert!(
        stdout1.contains("group-msg-alpha-38b"),
        "run 1 stdout: {stdout1}"
    );
    assert!(
        !stdout1.contains("inbox-beta-38b"),
        "run 1 stdout: {stdout1}"
    );
    assert!(
        !stdout1.contains("Followed beta 38b"),
        "run 1 stdout: {stdout1}"
    );
    assert!(
        !stdout1.contains("group-msg-beta-38b"),
        "run 1 stdout: {stdout1}"
    );

    phase.store(2, Ordering::SeqCst);
    let out2 = run_once().await?;
    assert!(
        out2.status.success(),
        "run 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        saw_sse_cursor.load(Ordering::SeqCst),
        "run 2 must send Last-Event-ID == {sse_evt1}"
    );
    assert!(
        saw_follow_cursor.load(Ordering::SeqCst),
        "run 2 must pass following ?after={f_evt1}"
    );
    assert!(
        saw_group_cursor.load(Ordering::SeqCst),
        "run 2 must pass group ?since={msg_evt_1}"
    );
    assert!(
        stdout2.contains("inbox-beta-38b"),
        "run 2 stdout: {stdout2}"
    );
    assert!(
        stdout2.contains("Followed beta 38b"),
        "run 2 stdout: {stdout2}"
    );
    assert!(
        stdout2.contains("group-msg-beta-38b"),
        "run 2 stdout: {stdout2}"
    );
    assert!(
        !stdout2.contains("inbox-alpha-38b"),
        "run 2 stdout: {stdout2}"
    );
    assert!(
        !stdout2.contains("Followed alpha 38b"),
        "run 2 stdout: {stdout2}"
    );
    assert!(
        !stdout2.contains("group-msg-alpha-38b"),
        "run 2 stdout: {stdout2}"
    );

    let c_sse: serde_json::Value =
        serde_json::from_slice(&fs::read(hgy_home.join("watch-cursor.json"))?)?;
    assert_eq!(c_sse["cursor"].as_str(), Some(sse_evt2.as_str()));

    let c_fol: serde_json::Value =
        serde_json::from_slice(&fs::read(hgy_home.join("watch-cursor.json.following"))?)?;
    assert_eq!(c_fol["cursor"].as_str(), Some(f_evt2.as_str()));

    let c_grp: serde_json::Value =
        serde_json::from_slice(&fs::read(hgy_home.join("watch-cursor.json.groups"))?)?;
    assert_eq!(
        c_grp["groups"][&grp_id]["last_msg_id"].as_str(),
        Some(msg_evt_2.as_str())
    );
    assert!(!home.join(".hgy").exists());

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
