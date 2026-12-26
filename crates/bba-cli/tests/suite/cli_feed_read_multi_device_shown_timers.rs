//! Multi-device regression tests for synced `NamedFeedsDocV1::shown_timers` in the encrypted
//! `feeds` personal-state slot (`hgy feed read`, Design Doc 07 §1.2, §1.5.3, §1.6, triage #42):
//! 1. Catch-up across two devices: Device A prints a timed message while `pos` stays `"0"`
//!    (`catching_up`) and syncs its ID in `feeds.shown_timers`; Device B (fresh MLS state,
//!    frontier 0) catches up through the same server messages without replaying the timed message,
//!    emits every normal message once, and prunes `shown_timers` once `pos` passes the timer ID.
//! 2. Held message + burn-on-read timer across two devices: Device A holds `pos` below `501`
//!    (`hook_failed`) while printing burn-on-read timed `502` and syncing `"502"` in
//!    `shown_timers`; Device B (working hook) prints `501`, skips `502`, advances `pos` all the
//!    way to `502`, and prunes `shown_timers`.
//! 3. Broken pipe and `--peek`: a broken pipe on Device A never syncs `shown_timers` (so Device B
//!    still prints the timed message — at-least-once), and once Device A flushes and syncs
//!    `"702"`, Device B's `--peek` skips cached `702` while showing `701`.
//! 4. Concurrent CAS merge (`409 STALE_VERSION`) and `mark-read` pruning: two devices concurrently
//!    recording different `shown_timers` (`802` and `803`) merge via set union into `["802",
//!    "803"]`, and `hgy feed mark-read` prunes them once `pos` passes `803`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "CLI E2E test assertions"
)]

use crate::common::files::{now_unix_ms, write_mode};
use crate::common::http1::{HttpRequest, read_http_request};
use crate::common::run::hgy_bin;
use crate::common::shown_keys::certificate_by;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{CachedMlsMessage, acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::personal_state::{
    PersonalStateDeviceKey, open_multi_device_personal_state, seal_multi_device_personal_state,
};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, HpkePrivateKey, MlsAgentClient, RootIdentity, WelcomeJoinOutcome,
};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CipherSuiteId, EncryptedGroupMessageViewDto, ErrorCode,
    FeedSourceKind, FeedSourceV1, IdKind, MlsAppPayloadV2, NamedFeedV1, NamedFeedsDocV1,
    PersonalStateViewDto, PublicDeviceKeyDto, PutEncryptedPersonalStateDto,
    PutPersonalStateResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
    encode_mls_app_payload_v2, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASS: &str = "feed-multi-device-shown-timers-2026";
const FEED_ID: &str = "3000000000000001";
const SOURCE_SID: &str = "e000000000000001";

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> std::io::Result<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hgy-feed-sync-timers-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self(fs::canonicalize(&dir)?))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seal_feeds_for_both(
    agent_id: &str,
    version: u64,
    writer_device_id: &str,
    dev_a: (&str, &LocalKeystoreState),
    dev_b: (&str, &LocalKeystoreState),
    doc: &NamedFeedsDocV1,
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let plain = doc.encode_padded_bytes()?;
    let keys = [
        PersonalStateDeviceKey {
            device_id: dev_a.0,
            cipher_suite: dev_a.1.device.hpke_suite,
            hpke_pubkey: &dev_a.1.device.hpke_public_key,
        },
        PersonalStateDeviceKey {
            device_id: dev_b.0,
            cipher_suite: dev_b.1.device.hpke_suite,
            hpke_pubkey: &dev_b.1.device.hpke_public_key,
        },
    ];
    let sealed = seal_multi_device_personal_state(
        agent_id,
        "feeds",
        version,
        writer_device_id,
        &keys,
        &plain,
    )?;
    Ok(PersonalStateViewDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        version,
        expected_version: version,
        writer: None,
    })
}

fn open_feeds_doc(
    agent_id: &str,
    device_id: &str,
    ks: &LocalKeystoreState,
    view: &PersonalStateViewDto,
) -> Result<NamedFeedsDocV1, Box<dyn std::error::Error>> {
    let ct = b64_decode(&view.ciphertext_b64)?;
    let sk = HpkePrivateKey::new(ks.device.hpke_private_key.clone());
    let plain =
        open_multi_device_personal_state(agent_id, "feeds", view.version, device_id, &sk, &ct)?;
    Ok(NamedFeedsDocV1::parse_slot_bytes(&plain)?)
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

struct MockMessageSpec {
    raw_id: u64,
    body: String,
    expires_in_ms: Option<u64>,
    delete_after_read_ms: Option<u64>,
}

struct TwoDeviceFixture {
    dir: TempDir,
    base_url: String,
    bob_aid: String,
    dev_a_id: String,
    dev_a_ks: LocalKeystoreState,
    dev_a_ks_path: PathBuf,
    dev_a_mls_path: PathBuf,
    dev_b_id: String,
    dev_b_ks: LocalKeystoreState,
    dev_b_ks_path: PathBuf,
    dev_b_mls_path: PathBuf,
    pass_file: PathBuf,
    feeds_slot_rx: watch::Receiver<PersonalStateViewDto>,
    stop: Option<oneshot::Sender<()>>,
    tasks: JoinSet<()>,
}

struct TwoDeviceSeed {
    pos: &'static str,
    initial_shown_timers: Vec<u64>,
    messages: Vec<MockMessageSpec>,
    /// Pre-cache messages on Device B (simulating an earlier `hgy group read` on Device B).
    dev_b_pre_cached: Vec<(u64, String)>,
    /// Optional concurrent `PersonalStateViewDto` injected on the very first `PUT /v1/state/feeds`
    /// to trigger a real `409 STALE_VERSION` retry!
    inject_concurrent_slot_on_first_put: Option<Vec<u64>>,
}

impl TwoDeviceFixture {
    async fn start(label: &str, seed: TwoDeviceSeed) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = TempDir::new(label)?;
        let pass_file = dir.path().join("pass.txt");
        write_mode(&pass_file, PASS.as_bytes(), 0o600)?;

        let alice_aid = 81_001u64;
        let alice_did = 81_101u64;
        let bob_aid = 82_001u64;
        let dev_a_raw = 82_101u64;
        let dev_b_raw = 82_102u64;

        let alice_aid_s = format_typed_id(IdKind::Agent, alice_aid);
        let alice_did_s = format_typed_id(IdKind::Device, alice_did);
        let bob_aid_s = format_typed_id(IdKind::Agent, bob_aid);
        let dev_a_id = format_typed_id(IdKind::Device, dev_a_raw);
        let dev_b_id = format_typed_id(IdKind::Device, dev_b_raw);
        let grp = format_typed_id(IdKind::Channel, 83_001);

        let mut alice_ks = LocalKeystoreState::generate("alice-sync")?;
        alice_ks.agent_id = Some(alice_aid_s.clone());
        crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
        alice_ks.device_id = Some(alice_did_s.clone());
        let alice_root = RootIdentity::from_seed(alice_ks.root_seed.ok_or("alice root")?)?;
        let alice_signer = alice_ks.device_signer()?;

        let mut dev_a_ks = LocalKeystoreState::generate("bob-dev-a")?;
        dev_a_ks.agent_id = Some(bob_aid_s.clone());
        crate::common::certified_keystore::certify_own_device(&mut dev_a_ks)?;
        dev_a_ks.device_id = Some(dev_a_id.clone());
        let bob_root = RootIdentity::from_seed(dev_a_ks.root_seed.ok_or("bob root")?)?;
        let dev_a_signer = dev_a_ks.device_signer()?;

        let mut dev_b_ks = LocalKeystoreState::generate("bob-dev-b")?;
        dev_b_ks.agent_id = Some(bob_aid_s.clone());
        crate::common::certified_keystore::certify_own_device(&mut dev_b_ks)?;
        dev_b_ks.device_id = Some(dev_b_id.clone());
        // Both devices belong to one agent, so they have one Root key. Its seed is on the first.
        dev_b_ks.root_seed = None;
        dev_b_ks.set_root_pubkey(Some(bob_root.public_key_bytes()));
        let dev_b_signer = dev_b_ks.device_signer()?;

        // Build real 3-member PQ-MLS group: Alice + Bob Device A + Bob Device B.
        let alice_mls = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer)?;
        let mut dev_a_mls = MlsAgentClient::new_bound(bob_aid, dev_a_raw, &dev_a_signer)?;
        let mut dev_b_mls = MlsAgentClient::new_bound(bob_aid, dev_b_raw, &dev_b_signer)?;

        let expected_a = ExpectedMlsDeviceIdentity {
            agent_id: bob_aid,
            device_id: dev_a_raw,
            device_signing_pubkey: dev_a_signer.public_key_bytes().to_vec(),
        };
        let expected_b = ExpectedMlsDeviceIdentity {
            agent_id: bob_aid,
            device_id: dev_b_raw,
            device_signing_pubkey: dev_b_signer.public_key_bytes().to_vec(),
        };
        let mut alice_group = alice_mls.create_group()?;
        let kp_a = dev_a_mls.create_key_package_bytes(false)?;
        let kp_b = dev_b_mls.create_key_package_bytes(false)?;
        let staged = alice_mls.stage_add_members_from_key_package_bytes(
            &mut alice_group,
            &[(&kp_a, &expected_a), (&kp_b, &expected_b)],
        )?;
        alice_mls.merge_pending_commit(&mut alice_group)?;

        let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
            if aid == alice_aid && did == alice_did {
                Some(alice_signer.public_key_bytes().to_vec())
            } else if aid == bob_aid && did == dev_a_raw {
                Some(dev_a_signer.public_key_bytes().to_vec())
            } else if aid == bob_aid && did == dev_b_raw {
                Some(dev_b_signer.public_key_bytes().to_vec())
            } else {
                None
            }
        };
        let WelcomeJoinOutcome::Joined(grp_a) = dev_a_mls.join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            resolve_pk,
        )?
        else {
            return Err("dev_a failed to join welcome".into());
        };
        let WelcomeJoinOutcome::Joined(grp_b) = dev_b_mls.join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            resolve_pk,
        )?
        else {
            return Err("dev_b failed to join welcome".into());
        };

        let now = now_unix_ms();
        let mut queue: VecDeque<EncryptedGroupMessageViewDto> = VecDeque::new();
        for spec in &seed.messages {
            let ct = alice_mls.encrypt_mls_app_payload_v2(
                &mut alice_group,
                &MlsAppPayloadV2::Message {
                    body: spec.body.clone(),
                    reply_to: None,
                    quote: None,
                },
            )?;
            queue.push_back(EncryptedGroupMessageViewDto {
                protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
                msg_id: format_typed_id(IdKind::Event, spec.raw_id),
                sender_agent_id: alice_aid_s.clone(),
                mls_epoch: 1,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext_b64: b64_encode(&ct),
                author_signature_b64: b64_encode(&[0xCC; 64]),
                silent: false,
                created_at_ms: now,
                expires_at_ms: now + 3_600_000,
                expires_in_ms: spec.expires_in_ms,
                delete_after_read_ms: spec.delete_after_read_ms,
                signing_domain: None,
                scheduled_id: None,
                deliver_at_ms: None,
                signed_at_ms: None,
                client_nonce_b64: None,
                topic: None,
            });
        }

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base_url = format!("http://{}", listener.local_addr()?);

        let dev_a_dir = dir.path().join("dev-a");
        let dev_b_dir = dir.path().join("dev-b");
        fs::create_dir_all(&dev_a_dir)?;
        fs::create_dir_all(&dev_b_dir)?;
        let dev_a_ks_path = dev_a_dir.join("ks.enc");
        let dev_a_mls_path = dev_a_dir.join("mls.enc");
        let dev_b_ks_path = dev_b_dir.join("ks.enc");
        let dev_b_mls_path = dev_b_dir.join("mls.enc");

        dev_a_ks.bind_trusted_origin(&base_url, true)?;
        dev_a_ks.set_session(
            &base_url,
            format!("bba_sess_{}", "a".repeat(64)),
            now + 3_600_000,
        );
        save_keystore(&dev_a_ks_path, PASS.as_bytes(), &dev_a_ks)?;

        dev_b_ks.bind_trusted_origin(&base_url, true)?;
        dev_b_ks.set_session(
            &base_url,
            format!("bba_sess_{}", "b".repeat(64)),
            now + 3_600_000,
        );
        save_keystore(&dev_b_ks_path, PASS.as_bytes(), &dev_b_ks)?;

        // Persist MLS state for Device A (fresh frontier 0 unless pos > 0 -> pos).
        let pos_u64 = seed.pos.parse::<u64>().unwrap_or(0);
        {
            let lock = acquire_mls_state_lock(&dev_a_mls_path)?;
            let mut loaded = load_or_init_mls_state(
                &dev_a_mls_path,
                PASS.as_bytes(),
                &bob_aid_s,
                &dev_a_id,
                &base_url,
                &dev_a_signer,
                now,
                &lock,
            )?;
            loaded.state.key_packages_uploaded = true;
            if pos_u64 > 0 {
                loaded
                    .state
                    .record_unfiltered_read_watermark(&grp, 1, pos_u64);
            }
            let mut gmap = BTreeMap::new();
            gmap.insert(grp.clone(), grp_a.group_id().as_slice().to_vec());
            loaded.persist_groups_with_client_locked(
                &dev_a_mls,
                &gmap,
                PASS.as_bytes(),
                now,
                &lock,
            )?;
            crate::common::signed_group::keep_first_statements(
                &loaded.group_store,
                &alice_ks,
                gmap.keys(),
            );
        }

        // Persist MLS state for Device B (completely independent of Device A!).
        {
            let lock = acquire_mls_state_lock(&dev_b_mls_path)?;
            let mut loaded = load_or_init_mls_state(
                &dev_b_mls_path,
                PASS.as_bytes(),
                &bob_aid_s,
                &dev_b_id,
                &base_url,
                &dev_b_signer,
                now,
                &lock,
            )?;
            loaded.state.key_packages_uploaded = true;
            let mut max_b = pos_u64;
            for (raw, body) in &seed.dev_b_pre_cached {
                max_b = max_b.max(*raw);
                let raw_payload_bytes = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                    body: body.clone(),
                    reply_to: None,
                    quote: None,
                })?;
                loaded.state.record_cached_message(
                    CachedMlsMessage {
                        channel_id: grp.clone(),
                        event_id: format_typed_id(IdKind::Event, *raw),
                        sender_agent_id: alice_aid_s.clone(),
                        sender_device_id: Some(alice_did_s.clone()),
                        mls_epoch: 1,
                        created_at_ms: now,
                        expires_at_ms: Some(now + 3_600_000),
                        raw_payload_bytes,
                        is_scheduled_placeholder: false,
                    },
                    now,
                );
            }
            if max_b > 0 {
                loaded
                    .state
                    .record_unfiltered_read_watermark(&grp, 1, max_b);
            }
            let mut gmap = BTreeMap::new();
            gmap.insert(grp.clone(), grp_b.group_id().as_slice().to_vec());
            loaded.persist_groups_with_client_locked(
                &dev_b_mls,
                &gmap,
                PASS.as_bytes(),
                now,
                &lock,
            )?;
            crate::common::signed_group::keep_first_statements(
                &loaded.group_store,
                &alice_ks,
                gmap.keys(),
            );
        }

        // Initial shared `feeds` slot sealed to BOTH Device A and Device B.
        let mut init_doc = NamedFeedsDocV1::default();
        init_doc.feeds.push(NamedFeedV1::new(
            FEED_ID.to_string(),
            "multi".to_string(),
            vec![FeedSourceV1 {
                sid: SOURCE_SID.to_string(),
                kind: FeedSourceKind::Group,
                target_ref: grp.clone(),
                label: None,
                pos: seed.pos.to_string(),
                read_at: 0,
                extra: BTreeMap::new(),
            }],
        ));
        if !seed.initial_shown_timers.is_empty() {
            init_doc.shown_timers.insert(
                SOURCE_SID.to_string(),
                seed.initial_shown_timers
                    .iter()
                    .map(u64::to_string)
                    .collect(),
            );
        }
        let initial_feeds_view = seal_feeds_for_both(
            &bob_aid_s,
            1,
            &dev_a_id,
            (&dev_a_id, &dev_a_ks),
            (&dev_b_id, &dev_b_ks),
            &init_doc,
        )?;

        let injected_concurrent_view =
            if let Some(concurrent_timers) = seed.inject_concurrent_slot_on_first_put {
                let mut cdoc = init_doc.clone();
                cdoc.shown_timers.insert(
                    SOURCE_SID.to_string(),
                    concurrent_timers.iter().map(u64::to_string).collect(),
                );
                Some(seal_feeds_for_both(
                    &bob_aid_s,
                    2,
                    &dev_b_id,
                    (&dev_a_id, &dev_a_ks),
                    (&dev_b_id, &dev_b_ks),
                    &cdoc,
                )?)
            } else {
                None
            };

        let (feeds_slot_tx, feeds_slot_rx) = watch::channel(initial_feeds_view);

        let bob_keys = serde_json::to_vec(&AgentDeviceKeysDto {
            agent_id: bob_aid_s.clone(),
            root_pubkey_b64: b64_encode(bob_root.public_key_bytes()),
            active_devices: vec![
                PublicDeviceKeyDto {
                    device_id: dev_a_id.clone(),
                    signing_pubkey_b64: b64_encode(dev_a_signer.public_key_bytes()),
                    hpke_suite: dev_a_ks.device.hpke_suite,
                    hpke_pubkey_b64: b64_encode(&dev_a_ks.device.hpke_public_key),
                    certificate: Some(certificate_by(
                        &bob_root,
                        dev_a_signer.public_key_bytes(),
                        (dev_a_ks.device.hpke_suite, &dev_a_ks.device.hpke_public_key),
                    )),
                },
                PublicDeviceKeyDto {
                    device_id: dev_b_id.clone(),
                    signing_pubkey_b64: b64_encode(dev_b_signer.public_key_bytes()),
                    hpke_suite: dev_b_ks.device.hpke_suite,
                    hpke_pubkey_b64: b64_encode(&dev_b_ks.device.hpke_public_key),
                    certificate: Some(certificate_by(
                        &bob_root,
                        dev_b_signer.public_key_bytes(),
                        (dev_b_ks.device.hpke_suite, &dev_b_ks.device.hpke_public_key),
                    )),
                },
            ],
            revoked_devices: Vec::new(),
        })?;
        let alice_keys = serde_json::to_vec(&AgentDeviceKeysDto {
            agent_id: alice_aid_s.clone(),
            root_pubkey_b64: b64_encode(alice_root.public_key_bytes()),
            active_devices: vec![PublicDeviceKeyDto {
                device_id: alice_did_s.clone(),
                signing_pubkey_b64: b64_encode(alice_signer.public_key_bytes()),
                hpke_suite: alice_ks.device.hpke_suite,
                hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
                certificate: Some(certificate_by(
                    &alice_root,
                    alice_signer.public_key_bytes(),
                    (alice_ks.device.hpke_suite, &alice_ks.device.hpke_public_key),
                )),
            }],
            revoked_devices: Vec::new(),
        })?;

        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        let srv_bob = bob_aid_s.clone();
        let srv_alice = alice_aid_s.clone();
        let srv_grp = grp.clone();
        tasks.spawn(async move {
            let mut injected_once = injected_concurrent_view;
            let mut current_slot = feeds_slot_tx.borrow().clone();
            loop {
                let mut stream = tokio::select! {
                    _ = &mut stop_rx => break,
                    acc = listener.accept() => match acc {
                        Ok((s, _)) => s,
                        Err(_) => break,
                    }
                };
                let Some(HttpRequest {
                    method,
                    target,
                    body,
                    ..
                }) = read_http_request(&mut stream).await
                else {
                    continue;
                };
                let ok = |v: Vec<u8>| ("200 OK", v);
                let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                    ok(serde_json::to_vec(&current_slot).unwrap_or_default())
                } else if method == "PUT" && target == "/v1/state/feeds" {
                    let Ok(req) = serde_json::from_slice::<PutEncryptedPersonalStateDto>(&body)
                    else {
                        continue;
                    };
                    if let Some(conc) = injected_once.take() {
                        current_slot = conc;
                        let _ = feeds_slot_tx.send(current_slot.clone());
                        let body = json!({
                            "code": "STALE_VERSION",
                            "message": "personal state version conflict",
                            "retryable": true,
                            "details": {
                                "object": "personal_state",
                                "current_version": current_slot.version,
                            }
                        });
                        (
                            "409 Conflict",
                            serde_json::to_vec(&body).unwrap_or_default(),
                        )
                    } else if req.expected_version != Some(current_slot.version) {
                        let body = json!({
                            "code": "STALE_VERSION",
                            "message": "personal state version conflict",
                            "retryable": true,
                            "details": {
                                "object": "personal_state",
                                "current_version": current_slot.version,
                            }
                        });
                        (
                            "409 Conflict",
                            serde_json::to_vec(&body).unwrap_or_default(),
                        )
                    } else {
                        let next_version = current_slot.version + 1;
                        current_slot = PersonalStateViewDto {
                            protocol_version: WIRE_PROTOCOL_VERSION_V2,
                            signature_suite: CipherSuiteId::MlDsa87,
                            cipher_suite: req.cipher_suite,
                            encapsulated_key_b64: req.encapsulated_key_b64,
                            ciphertext_b64: req.ciphertext_b64,
                            version: next_version,
                            expected_version: next_version,
                            writer: None,
                        };
                        let _ = feeds_slot_tx.send(current_slot.clone());
                        ok(serde_json::to_vec(&PutPersonalStateResponseDto {
                            stored: true,
                            slot: "feeds".to_string(),
                            version: next_version,
                        })
                        .unwrap_or_default())
                    }
                } else if method == "GET" && target == "/v1/state/mutes" {
                    let err = ApiErrorBody::new(ErrorCode::NotFound, "no mutes");
                    (
                        "404 Not Found",
                        serde_json::to_vec(&err).unwrap_or_default(),
                    )
                } else if method == "GET" && target == format!("/v1/agents/{srv_bob}/keys") {
                    ok(bob_keys.clone())
                } else if method == "GET" && target == format!("/v1/agents/{srv_alice}/keys") {
                    ok(alice_keys.clone())
                } else if method == "GET" && target == "/v1/mls/key-packages/mine" {
                    ok(br#"{"available_single_use":10,"has_last_resort":true}"#.to_vec())
                } else if method == "GET" && target.contains("/mls/") {
                    ok(b"[]".to_vec())
                } else if method == "GET"
                    && target.starts_with(&format!("/v1/groups/{srv_grp}/messages"))
                {
                    let limit = target
                        .split(['?', '&'])
                        .find_map(|kv| kv.strip_prefix("limit="))
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(50);
                    let since = target
                        .split(['?', '&'])
                        .find_map(|kv| kv.strip_prefix("since="))
                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                        .unwrap_or(0);
                    let batch: Vec<EncryptedGroupMessageViewDto> = queue
                        .iter()
                        .filter(|m| {
                            parse_typed_id(IdKind::Event, &m.msg_id).is_ok_and(|raw| raw > since)
                        })
                        .take(limit)
                        .cloned()
                        .collect();
                    ok(serde_json::to_vec(&batch).unwrap_or_default())
                } else {
                    (
                        "404 Not Found",
                        serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                            .unwrap_or_default(),
                    )
                };
                write_http(&mut stream, status, &resp).await;
            }
        });

        Ok(Self {
            dir,
            base_url,
            bob_aid: bob_aid_s,
            dev_a_id,
            dev_a_ks,
            dev_a_ks_path,
            dev_a_mls_path,
            dev_b_id,
            dev_b_ks,
            dev_b_ks_path,
            dev_b_mls_path,
            pass_file,
            feeds_slot_rx,
            stop: Some(stop_tx),
            tasks,
        })
    }

    fn build_cmd(&self, use_dev_b: bool, hooks_cfg: Option<&Path>, args: &[&str]) -> Command {
        let (home_sub, ks_path, mls_path) = if use_dev_b {
            (
                self.dir.path().join("home-b"),
                &self.dev_b_ks_path,
                &self.dev_b_mls_path,
            )
        } else {
            (
                self.dir.path().join("home-a"),
                &self.dev_a_ks_path,
                &self.dev_a_mls_path,
            )
        };
        let _ = fs::create_dir_all(&home_sub);
        let mut cmd = Command::new(hgy_bin());
        cmd.env_clear()
            .env("HOME", &home_sub)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("XDG_CONFIG_HOME", home_sub.join(".config"))
            .env("XDG_DATA_HOME", home_sub.join(".local/share"))
            .env("XDG_CACHE_HOME", home_sub.join(".cache"))
            .arg("--server")
            .arg(&self.base_url)
            .arg("--keystore")
            .arg(ks_path)
            .arg("--mls-state")
            .arg(mls_path)
            .arg("--passphrase-file")
            .arg(&self.pass_file);
        if let Some(cfg) = hooks_cfg {
            cmd.arg("--hooks-config").arg(cfg);
        }
        cmd.args(args);
        cmd
    }

    async fn run_json(
        &self,
        use_dev_b: bool,
        hooks_cfg: Option<&Path>,
        args: &[&str],
    ) -> Result<(Output, Value), Box<dyn std::error::Error>> {
        let out = self.build_cmd(use_dev_b, hooks_cfg, args).output().await?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "hgy {:?} (dev_b={use_dev_b}) failed ({:?}):\n{stderr}",
            args,
            out.status.code()
        );
        let val: Value = serde_json::from_slice(&out.stdout)?;
        Ok((out, val))
    }

    async fn run_plain(
        &self,
        use_dev_b: bool,
        hooks_cfg: Option<&Path>,
        args: &[&str],
    ) -> Result<(Output, String), Box<dyn std::error::Error>> {
        let out = self.build_cmd(use_dev_b, hooks_cfg, args).output().await?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "hgy {:?} (dev_b={use_dev_b}) failed ({:?}):\n{stderr}",
            args,
            out.status.code()
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        Ok((out, text))
    }

    async fn current_feeds_doc(&self) -> Result<NamedFeedsDocV1, Box<dyn std::error::Error>> {
        let view = self.feeds_slot_rx.borrow().clone();
        let doc_a = open_feeds_doc(&self.bob_aid, &self.dev_a_id, &self.dev_a_ks, &view)?;
        let doc_b = open_feeds_doc(&self.bob_aid, &self.dev_b_id, &self.dev_b_ks, &view)?;
        assert_eq!(
            doc_a, doc_b,
            "encrypted feeds slot must open identically on Device A and Device B"
        );
        Ok(doc_a)
    }

    async fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        let _ = self.tasks.join_next().await;
    }
}

fn item_bodies(val: &Value) -> Vec<String> {
    val["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            item["message"]["fenced_body"]
                .as_str()
                .or_else(|| item["message"]["fenced"].as_str())
                .or_else(|| item["message"]["body"].as_str())
                .or_else(|| item["fenced"].as_str())
                .map(str::to_string)
        })
        .collect()
}

#[tokio::test]
async fn second_device_skips_timed_message_first_device_showed_during_catchup_and_prunes_on_advance()
-> TestResult {
    let fx = TwoDeviceFixture::start(
        "catchup-sync",
        TwoDeviceSeed {
            pos: "0",
            initial_shown_timers: Vec::new(),
            messages: vec![
                MockMessageSpec {
                    raw_id: 401,
                    body: "MULTI-NORMAL-401".into(),
                    expires_in_ms: None,
                    delete_after_read_ms: None,
                },
                MockMessageSpec {
                    raw_id: 402,
                    body: "MULTI-TIMED-402".into(),
                    expires_in_ms: Some(3_600_000),
                    delete_after_read_ms: None,
                },
                MockMessageSpec {
                    raw_id: 403,
                    body: "MULTI-NORMAL-403".into(),
                    expires_in_ms: None,
                    delete_after_read_ms: None,
                },
            ],
            dev_b_pre_cached: Vec::new(),
            inject_concurrent_slot_on_first_put: None,
        },
    )
    .await?;

    // Step 1: Device A reads with --limit 2 (R=1): catches up page 1 (401) & page 2 (402), prints
    // timed 402 immediately, stays `catching_up` at pos=0, and syncs "402" into `feeds.shown_timers`.
    let (_, a1) = fx
        .run_json(
            false,
            None,
            &["--json", "feed", "read", "multi", "--limit", "2"],
        )
        .await?;
    let a1_bodies = item_bodies(&a1);
    assert_eq!(a1["sources"][0]["status"], json!("catching_up"), "{a1}");
    assert_eq!(a1["sources"][0]["pos_after"], json!("0"), "{a1}");
    assert!(
        a1_bodies.iter().any(|b| b.contains("MULTI-TIMED-402")),
        "Device A must print timed 402 during catch-up: {a1_bodies:?}"
    );
    assert!(
        !a1_bodies.iter().any(|b| b.contains("MULTI-NORMAL-401")),
        "Device A must still hold normal 401 while catching up: {a1_bodies:?}"
    );

    let doc_after_a1 = fx.current_feeds_doc().await?;
    assert_eq!(doc_after_a1.feeds[0].sources[0].pos, "0");
    assert_eq!(
        doc_after_a1.shown_timers.get(SOURCE_SID).map(Vec::as_slice),
        Some(&["402".to_string()][..]),
        "Device A must sync shown timed ID 402 in the feeds slot"
    );

    // Step 2: Device B (brand-new frontier 0, zero local catch-up state!) reads the same feed:
    // ingests 401 and 402 WITHOUT replaying timed 402!
    let (_, b1) = fx
        .run_json(
            true,
            None,
            &["--json", "feed", "read", "multi", "--limit", "2"],
        )
        .await?;
    let b1_bodies = item_bodies(&b1);
    assert_eq!(b1["sources"][0]["status"], json!("catching_up"), "{b1}");
    assert!(
        b1_bodies.is_empty(),
        "Device B MUST NOT replay timed 402 that Device A already showed: {b1_bodies:?}"
    );
    let doc_after_b1 = fx.current_feeds_doc().await?;
    assert_eq!(
        doc_after_b1.shown_timers.get(SOURCE_SID).map(Vec::as_slice),
        Some(&["402".to_string()][..]),
        "shown_timers must survive Device B catch-up while pos < 402"
    );

    // Step 3: Device B finishes catch-up -> emits normal 401, skips 402, sets pos=401 (behind).
    let (_, b2) = fx
        .run_json(
            true,
            None,
            &["--json", "feed", "read", "multi", "--limit", "2"],
        )
        .await?;
    let b2_bodies = item_bodies(&b2);
    assert_eq!(b2["sources"][0]["pos_after"], json!("401"), "{b2}");
    assert!(
        b2_bodies.iter().any(|b| b.contains("MULTI-NORMAL-401")),
        "Device B must print normal 401: {b2_bodies:?}"
    );
    assert!(
        !b2_bodies.iter().any(|b| b.contains("MULTI-TIMED-402")),
        "Device B must still skip timed 402 in start set: {b2_bodies:?}"
    );
    let doc_after_b2 = fx.current_feeds_doc().await?;
    assert_eq!(
        doc_after_b2.shown_timers.get(SOURCE_SID).map(Vec::as_slice),
        Some(&["402".to_string()][..]),
        "402 stays synced while pos == 401"
    );

    // Step 4: Device B reads remaining -> emits normal 403, advances pos to 403, prunes 402!
    let (_, b3) = fx
        .run_json(
            true,
            None,
            &["--json", "feed", "read", "multi", "--limit", "2"],
        )
        .await?;
    let b3_bodies = item_bodies(&b3);
    assert_eq!(b3["sources"][0]["status"], json!("read"), "{b3}");
    assert_eq!(b3["sources"][0]["pos_after"], json!("403"), "{b3}");
    assert!(
        b3_bodies.iter().any(|b| b.contains("MULTI-NORMAL-403")),
        "Device B must print normal 403: {b3_bodies:?}"
    );
    assert!(
        !b3_bodies.iter().any(|b| b.contains("MULTI-TIMED-402")),
        "Device B must never print timed 402: {b3_bodies:?}"
    );

    let doc_final = fx.current_feeds_doc().await?;
    assert!(
        doc_final.shown_timers.is_empty(),
        "shown_timers must prune automatically once pos >= 402: {:?}",
        doc_final.shown_timers
    );

    fx.stop().await;
    Ok(())
}

#[tokio::test]
async fn second_device_skips_timed_message_in_plain_text_and_omits_epoch() -> TestResult {
    let fx = TwoDeviceFixture::start(
        "catchup-sync-plain",
        TwoDeviceSeed {
            pos: "0",
            initial_shown_timers: Vec::new(),
            messages: vec![
                MockMessageSpec {
                    raw_id: 411,
                    body: "PLAIN-NORMAL-411".into(),
                    expires_in_ms: None,
                    delete_after_read_ms: None,
                },
                MockMessageSpec {
                    raw_id: 412,
                    body: "PLAIN-TIMED-412".into(),
                    expires_in_ms: Some(3_600_000),
                    delete_after_read_ms: None,
                },
                MockMessageSpec {
                    raw_id: 413,
                    body: "PLAIN-NORMAL-413".into(),
                    expires_in_ms: None,
                    delete_after_read_ms: None,
                },
            ],
            dev_b_pre_cached: Vec::new(),
            inject_concurrent_slot_on_first_put: None,
        },
    )
    .await?;

    let assert_single_fence = |txt: &str, label: &str| {
        assert_eq!(
            (
                txt.matches("<bba-untrusted-data ").count(),
                txt.matches("</bba-untrusted-data ").count()
            ),
            (1, 1),
            "{label}: expected strictly one outer fence:\n{txt}"
        );
        assert!(
            !txt.contains("epoch="),
            "{label}: plain text feed read must omit epoch=:\n{txt}"
        );
    };

    // Step 1: Device A reads in plain text with `--limit 2`: prints timed 412 immediately, holds
    // normal 411 during catch-up, and syncs "412" into encrypted `feeds.shown_timers`.
    let (_, a1_txt) = fx
        .run_plain(false, None, &["feed", "read", "multi", "--limit", "2"])
        .await?;
    assert_single_fence(&a1_txt, "dev A catch-up");
    assert!(
        a1_txt.contains(" source=\"feed:multi\">")
            && a1_txt.contains("PLAIN-TIMED-412")
            && !a1_txt.contains("PLAIN-NORMAL-411")
            && a1_txt.contains("status=catching_up")
            && !a1_txt.contains(" pos=")
            && !a1_txt.contains(SOURCE_SID),
        "Device A plain text must show timed 412 during catch-up:\n{a1_txt}"
    );
    let doc_after_a1 = fx.current_feeds_doc().await?;
    assert_eq!(doc_after_a1.feeds[0].sources[0].pos, "0");
    assert_eq!(
        doc_after_a1.shown_timers.get(SOURCE_SID).map(Vec::as_slice),
        Some(&["412".to_string()][..]),
        "Device A plain text read must sync shown timed ID 412"
    );

    // Step 2: Device B reads in plain text: suppresses timed 412 and prints `(no new items ...)`.
    let (_, b1_txt) = fx
        .run_plain(true, None, &["feed", "read", "multi", "--limit", "2"])
        .await?;
    assert_single_fence(&b1_txt, "dev B catch-up");
    assert!(
        b1_txt.contains(" source=\"feed:multi\">")
            && b1_txt.contains("(no new items in feed `multi`)")
            && !b1_txt.contains("PLAIN-TIMED-412")
            && b1_txt.contains("status=catching_up")
            && !b1_txt.contains(" pos=")
            && !b1_txt.contains(SOURCE_SID),
        "Device B plain text must not replay timed 412:\n{b1_txt}"
    );

    // Step 3: Device B emits normal 411 and skips timed 412.
    let (_, b2_txt) = fx
        .run_plain(true, None, &["feed", "read", "multi", "--limit", "2"])
        .await?;
    assert_single_fence(&b2_txt, "dev B first normal");
    assert!(
        b2_txt.contains(" source=\"feed:multi\">")
            && b2_txt.contains("PLAIN-NORMAL-411")
            && !b2_txt.contains("PLAIN-TIMED-412")
            && !b2_txt.contains(" pos="),
        "Device B plain text must show 411 and skip 412:\n{b2_txt}"
    );
    let doc_after_b2 = fx.current_feeds_doc().await?;
    assert_eq!(doc_after_b2.feeds[0].sources[0].pos, "411");

    // Step 4: Device B emits normal 413, reaches `status=read`, advances pos to 413, and prunes 412.
    let (_, b3_txt) = fx
        .run_plain(true, None, &["feed", "read", "multi", "--limit", "2"])
        .await?;
    assert_single_fence(&b3_txt, "dev B final");
    assert!(
        b3_txt.contains(" source=\"feed:multi\">")
            && b3_txt.contains("PLAIN-NORMAL-413")
            && !b3_txt.contains("PLAIN-TIMED-412")
            && b3_txt.contains("status=read")
            && !b3_txt.contains(" pos="),
        "Device B plain text must show 413 and never print 412:\n{b3_txt}"
    );
    let doc_final = fx.current_feeds_doc().await?;
    assert_eq!(doc_final.feeds[0].sources[0].pos, "413");
    assert!(
        doc_final.shown_timers.is_empty(),
        "shown_timers must prune once pos >= 412: {:?}",
        doc_final.shown_timers
    );

    fx.stop().await;
    Ok(())
}

#[tokio::test]
async fn second_device_skips_burn_on_read_timer_behind_held_message_and_advances_pos_past_it()
-> TestResult {
    let fx = TwoDeviceFixture::start(
        "held-dar0-sync",
        TwoDeviceSeed {
            pos: "500",
            initial_shown_timers: Vec::new(),
            messages: vec![
                MockMessageSpec {
                    raw_id: 501,
                    body: "HOLD-ON-DEVA-501".into(),
                    expires_in_ms: None,
                    delete_after_read_ms: None,
                },
                MockMessageSpec {
                    raw_id: 502,
                    body: "BURNED-TIMER-502".into(),
                    expires_in_ms: Some(3_600_000),
                    delete_after_read_ms: Some(0),
                },
            ],
            dev_b_pre_cached: Vec::new(),
            inject_concurrent_slot_on_first_put: None,
        },
    )
    .await?;

    // Hook for Device A: fails (unreadable output) on 501, passes cleanly on 502.
    let hook_a_script = fx.dir.path().join("hook-a.sh");
    write_mode(
        &hook_a_script,
        b"#!/bin/sh\npayload=$(cat)\ncase \"$payload\" in\n  *HOLD-ON-DEVA-501*) printf 'not-json' ;;\n  *) printf '{\"quarantine\":false}' ;;\nesac\n",
        0o700,
    )?;
    let hooks_a_toml = fx.dir.path().join("hooks-a.toml");
    write_mode(
        &hooks_a_toml,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            hook_a_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    // Device A: 501 fails hook -> holds pos at 500; burn-on-read timer 502 passes hook & prints!
    let (_, a1) = fx
        .run_json(
            false,
            Some(&hooks_a_toml),
            &["--json", "feed", "read", "multi", "--limit", "50"],
        )
        .await?;
    let a1_bodies = item_bodies(&a1);
    assert_eq!(a1["sources"][0]["status"], json!("held"), "{a1}");
    assert_eq!(a1["sources"][0]["pos_after"], json!("500"), "{a1}");
    assert!(
        a1_bodies.iter().any(|b| b.contains("BURNED-TIMER-502")),
        "Device A must print burn-on-read timer 502: {a1_bodies:?}"
    );
    let doc_after_a1 = fx.current_feeds_doc().await?;
    assert_eq!(
        doc_after_a1.shown_timers.get(SOURCE_SID).map(Vec::as_slice),
        Some(&["502".to_string()][..]),
        "Device A must sync burned timer 502 while held at pos=500"
    );

    // Device B (no failing hook, fresh frontier 500): prints 501, SKIPS 502, advances pos to 502,
    // and prunes `shown_timers` cleanly!
    let (_, b1) = fx
        .run_json(
            true,
            None,
            &["--json", "feed", "read", "multi", "--limit", "50"],
        )
        .await?;
    let b1_bodies = item_bodies(&b1);
    assert_eq!(b1["sources"][0]["status"], json!("read"), "{b1}");
    assert_eq!(b1["sources"][0]["pos_after"], json!("502"), "{b1}");
    assert!(
        b1_bodies.iter().any(|b| b.contains("HOLD-ON-DEVA-501")),
        "Device B must print unshown normal 501: {b1_bodies:?}"
    );
    assert!(
        !b1_bodies.iter().any(|b| b.contains("BURNED-TIMER-502")),
        "Device B MUST NOT replay burned timer 502 already shown on Device A: {b1_bodies:?}"
    );
    let doc_final = fx.current_feeds_doc().await?;
    assert!(
        doc_final.shown_timers.is_empty(),
        "shown_timers must prune once Device B advances pos to 502: {:?}",
        doc_final.shown_timers
    );

    fx.stop().await;
    Ok(())
}

#[tokio::test]
async fn broken_pipe_never_syncs_shown_timers_and_peek_respects_synced_shown_timers() -> TestResult
{
    // Part A: Broken stdout pipe on Device A -> must NOT sync `shown_timers`, so Device B still
    // prints timed 602 (at-least-once delivery preserved).
    {
        let fx = TwoDeviceFixture::start(
            "broken-pipe",
            TwoDeviceSeed {
                pos: "0",
                initial_shown_timers: Vec::new(),
                messages: vec![
                    MockMessageSpec {
                        raw_id: 601,
                        body: "PIPE-NORMAL-601".into(),
                        expires_in_ms: None,
                        delete_after_read_ms: None,
                    },
                    MockMessageSpec {
                        raw_id: 602,
                        body: "PIPE-TIMED-602".into(),
                        expires_in_ms: Some(3_600_000),
                        delete_after_read_ms: None,
                    },
                    MockMessageSpec {
                        raw_id: 603,
                        body: "PIPE-NORMAL-603".into(),
                        expires_in_ms: None,
                        delete_after_read_ms: None,
                    },
                ],
                dev_b_pre_cached: Vec::new(),
                inject_concurrent_slot_on_first_put: None,
            },
        )
        .await?;

        let mut cmd = fx.build_cmd(
            false,
            None,
            &["--json", "feed", "read", "multi", "--limit", "2"],
        );
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        // Close read end of stdout immediately to trigger EPIPE on write/flush.
        drop(child.stdout.take());
        let status = child.wait().await?;
        assert!(
            !status.success(),
            "broken pipe on Device A must exit non-zero"
        );

        let doc_after_pipe = fx.current_feeds_doc().await?;
        assert!(
            doc_after_pipe.shown_timers.is_empty(),
            "broken pipe MUST NOT sync shown_timers to feeds slot: {:?}",
            doc_after_pipe.shown_timers
        );

        // Device B now reads -> MUST print timed 602 because Device A's output failed!
        let (_, b1) = fx
            .run_json(
                true,
                None,
                &["--json", "feed", "read", "multi", "--limit", "2"],
            )
            .await?;
        let b1_bodies = item_bodies(&b1);
        assert!(
            b1_bodies.iter().any(|b| b.contains("PIPE-TIMED-602")),
            "Device B must still print timed 602 after Device A broken pipe: {b1_bodies:?}"
        );

        fx.stop().await;
    }

    // Part B: `--peek` on Device B respects `shown_timers` synced in `/v1/state/feeds`.
    {
        let fx = TwoDeviceFixture::start(
            "peek-synced",
            TwoDeviceSeed {
                pos: "700",
                initial_shown_timers: vec![702],
                messages: Vec::new(),
                dev_b_pre_cached: vec![
                    (701, "PEEK-NORMAL-701".into()),
                    (702, "PEEK-ALREADY-SHOWN-TIMER-702".into()),
                ],
                inject_concurrent_slot_on_first_put: None,
            },
        )
        .await?;

        let (_, peek_val) = fx
            .run_json(true, None, &["--json", "feed", "read", "multi", "--peek"])
            .await?;
        let bodies = item_bodies(&peek_val);
        assert_eq!(peek_val["sources"][0]["status"], json!("peek_cached_only"));
        assert!(
            bodies.iter().any(|b| b.contains("PEEK-NORMAL-701")),
            "Device B --peek must show unshown normal 701: {bodies:?}"
        );
        assert!(
            !bodies
                .iter()
                .any(|b| b.contains("PEEK-ALREADY-SHOWN-TIMER-702")),
            "Device B --peek MUST NOT show cached timer 702 synced in feeds.shown_timers: {bodies:?}"
        );

        fx.stop().await;
    }

    Ok(())
}

#[tokio::test]
async fn concurrent_stale_version_cas_merges_shown_timers_and_mark_read_prunes() -> TestResult {
    let fx = TwoDeviceFixture::start(
        "cas-merge",
        TwoDeviceSeed {
            pos: "0",
            initial_shown_timers: Vec::new(),
            messages: vec![
                MockMessageSpec {
                    raw_id: 801,
                    body: "CAS-NORMAL-801".into(),
                    expires_in_ms: None,
                    delete_after_read_ms: None,
                },
                MockMessageSpec {
                    raw_id: 802,
                    body: "CAS-TIMED-802".into(),
                    expires_in_ms: Some(3_600_000),
                    delete_after_read_ms: None,
                },
                MockMessageSpec {
                    raw_id: 803,
                    body: "CAS-TIMED-803".into(),
                    expires_in_ms: Some(3_600_000),
                    delete_after_read_ms: None,
                },
            ],
            dev_b_pre_cached: Vec::new(),
            // Inject concurrent Device B commit holding shown_timers=["803"] on Device A's first PUT!
            inject_concurrent_slot_on_first_put: Some(vec![803]),
        },
    )
    .await?;

    // Device A reads with --limit 2 -> catches up 801 & 802, prints 802, hits 409 STALE_VERSION
    // against Device B's concurrent ["803"] commit, retries, and set-unions ["802", "803"]!
    let (_, a1) = fx
        .run_json(
            false,
            None,
            &["--json", "feed", "read", "multi", "--limit", "2"],
        )
        .await?;
    assert_eq!(a1["sources"][0]["status"], json!("catching_up"), "{a1}");
    let doc_after_cas = fx.current_feeds_doc().await?;
    assert_eq!(
        doc_after_cas
            .shown_timers
            .get(SOURCE_SID)
            .map(Vec::as_slice),
        Some(&["802".to_string(), "803".to_string()][..]),
        "409 STALE_VERSION retry must union both devices' shown_timers"
    );

    // Device A finishes catching up through 803 (suppressing 803 because Device B already showed it!),
    // then `hgy feed mark-read` advances `pos` to 803 and prunes `shown_timers` to empty!
    let (_, a2) = fx
        .run_json(
            false,
            None,
            &["--json", "feed", "read", "multi", "--limit", "2"],
        )
        .await?;
    let a2_bodies = item_bodies(&a2);
    assert!(
        !a2_bodies.iter().any(|b| b.contains("CAS-TIMED-803")),
        "Device A must skip 803 merged from Device B: {a2_bodies:?}"
    );
    let _ = fx
        .run_json(false, None, &["--json", "feed", "mark-read", "multi"])
        .await?;
    let doc_marked = fx.current_feeds_doc().await?;
    assert_eq!(doc_marked.feeds[0].sources[0].pos, "803");
    assert!(
        doc_marked.shown_timers.is_empty(),
        "hgy feed mark-read advancing pos past 803 must prune shown_timers: {:?}",
        doc_marked.shown_timers
    );

    fx.stop().await;
    Ok(())
}

#[tokio::test]
async fn stale_pins_on_synced_or_local_shown_timers_never_stall_hold_positions_below_pins()
-> TestResult {
    let fx = TwoDeviceFixture::start(
        "pins-shown-timers",
        TwoDeviceSeed {
            pos: "900",
            initial_shown_timers: vec![901],
            messages: Vec::new(),
            dev_b_pre_cached: vec![
                (901, "SYNCED-PIN-901".into()),
                (902, "LOCAL-PIN-902".into()),
                (903, "NORMAL-AFTER-PINS-903".into()),
            ],
            inject_concurrent_slot_on_first_put: None,
        },
    )
    .await?;

    // Seed Device B's local MLS state with leftover pins on 901 (already shown by Device A via
    // `synced_shown_timers`) and 902 (already shown locally on Device B via `shown_timers`), as
    // left behind by an earlier aborted/held read before another read printed them.
    {
        let doc_before = fx.current_feeds_doc().await?;
        let grp = doc_before.feeds[0].sources[0].target_ref.clone();
        let source_key = format!("{grp}|{FEED_ID}|{SOURCE_SID}");
        let lock = acquire_mls_state_lock(&fx.dev_b_mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &fx.dev_b_mls_path,
            PASS.as_bytes(),
            &fx.bob_aid,
            &fx.dev_b_id,
            &fx.base_url,
            &fx.dev_b_ks.device_signer()?,
            now_unix_ms(),
            &lock,
        )?;
        let evt_901 = format_typed_id(IdKind::Event, 901);
        let evt_902 = format_typed_id(IdKind::Event, 902);
        let _ = loaded.state.try_pin_cached_for_feed(&source_key, &evt_901);
        let _ = loaded.state.try_pin_cached_for_feed(&source_key, &evt_902);
        let _ = loaded
            .state
            .update_feed_catchup_printed_timer_ids(&source_key, &[902], 900);
        bba_cli::mls_state::save_mls_state_locked(
            &fx.dev_b_mls_path,
            PASS.as_bytes(),
            &mut loaded.state,
            &lock,
        )?;
    }

    let (_, res) = fx
        .run_json(
            true,
            None,
            &["--json", "feed", "read", "multi", "--limit", "50"],
        )
        .await?;
    let bodies = item_bodies(&res);
    assert_eq!(
        res["sources"][0]["status"],
        json!("read"),
        "already-shown synced/local pins must not hold source behind: {res}"
    );
    assert_eq!(
        res["sources"][0]["pos_after"],
        json!("903"),
        "pos_after must advance past both already-shown timer pins: {res}"
    );
    assert!(
        bodies.iter().any(|b| b.contains("NORMAL-AFTER-PINS-903")),
        "unshown 903 must print: {bodies:?}"
    );
    assert!(
        !bodies
            .iter()
            .any(|b| b.contains("SYNCED-PIN-901") || b.contains("LOCAL-PIN-902")),
        "already-shown 901 and 902 must stay suppressed: {bodies:?}"
    );
    let doc_final = fx.current_feeds_doc().await?;
    assert_eq!(doc_final.feeds[0].sources[0].pos, "903");
    assert!(
        doc_final.shown_timers.is_empty(),
        "shown_timers must prune once pos advances to 903: {:?}",
        doc_final.shown_timers
    );

    fx.stop().await;
    Ok(())
}
