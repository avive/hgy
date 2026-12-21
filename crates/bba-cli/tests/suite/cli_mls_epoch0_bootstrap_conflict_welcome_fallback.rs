//! Deterministic CLI tests for Welcome-first recovery during concurrent DM/group bootstrap and
//! initial join races:
//!
//! 1. Post-POST 409 timing (`OnExternalCommitPost`):
//!    Bob sees `404` on `GET /v1/groups/{id}/mls/group-info`, loses `PUT` (`409`
//!    `mls_group_already_bootstrapped`), sees `[]` on `GET /v1/mls/welcomes`, fetches epoch-0
//!    `GroupInfo`, and POSTs `POST /v1/groups/{id}/mls/external-commit` (`expected_epoch = 0`).
//!    Meanwhile Alice commits `Add(bob_dev)` (`0 -> 1` + Welcome) and sends an epoch-1 DM message,
//!    causing Bob's External Commit to get `409 CONFLICT (actual=1)`. `hgy` rechecks Welcomes,
//!    adopts and acknowledges Alice's epoch-1 Welcome with zero second External Commit, and
//!    decrypts Alice's epoch-1 message.
//! 2. Pre-parent-GET timing after PUT 409 (`BeforePostConflictGroupInfoGet`):
//!    Bob loses `PUT` (`409`) and sees `[]` on the post-PUT `GET /v1/mls/welcomes`, then Alice
//!    commits `Add(bob_dev)` (`0 -> 1` + Welcome, publishing `grp:` and `wlc:` atomically) and
//!    sends an epoch-1 DM message IMMEDIATELY BEFORE Bob's next `GET /mls/group-info`. Bob gets
//!    epoch-1 `GroupInfo` (already containing his own device); `hgy` rechecks Welcomes strictly
//!    after fetching the parent and BEFORE staging/posting, adopts and acknowledges the epoch-1
//!    Welcome with ZERO External Commit POSTs, and decrypts Alice's epoch-1 message.
//! 3. Pre-parent-GET timing on initial join (`BeforeInitialGroupInfoGet`):
//!    Bob's initial `GET /v1/mls/welcomes` returns `[]`, then Alice commits `Add(bob_dev)`
//!    (`0 -> 1` + Welcome) and sends an epoch-1 DM message IMMEDIATELY BEFORE Bob's initial
//!    `GET /mls/group-info` probe succeeds `200 OK`. `hgy` adopts and acknowledges the epoch-1
//!    Welcome before staging with ZERO `PUT`s and ZERO External Commit POSTs, and decrypts
//!    Alice's epoch-1 message.

use bba_cli::keystore::{load_keystore, update_keystore};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, canonical_channel_msg_v2_bytes,
    canonical_mls_group_info_v2_bytes,
};
use bba_proto::{
    AckMlsWelcomeResponseDto, AgentDeviceKeysDto, CipherSuiteId, DmListResponseDto, DmStatus,
    DmViewDto, EncryptedGroupMessageViewDto, GroupInfoViewDto, IdKind, MlsAppPayloadV2,
    MlsWelcomeViewDto, PublicDeviceKeyDto, UploadKeyPackagesRequestDto,
    UploadKeyPackagesResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
    format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-epoch0-welcome-fallback-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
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

async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file);
    cmd.output().await
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn sign_group_info_view(
    channel_raw: u64,
    epoch: u64,
    pub_agent_raw: u64,
    pub_dev_raw: u64,
    pub_signer: &RootIdentity,
    gi_bytes: &[u8],
    tree_bytes: &[u8],
) -> Result<GroupInfoViewDto, Box<dyn std::error::Error>> {
    let ts = now_ms();
    let nonce = [0x11u8.wrapping_add(epoch as u8); 16];
    let sign_bytes = canonical_mls_group_info_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_raw,
        epoch,
        CipherSuiteId::MlsPqCnsa2Level5,
        gi_bytes,
        Some(tree_bytes),
        ts,
        &nonce,
    );
    let sig = pub_signer.sign_bytes(&sign_bytes)?;
    Ok(GroupInfoViewDto {
        group_id: format_typed_id(IdKind::Channel, channel_raw),
        epoch,
        publisher_agent_id: format_typed_id(IdKind::Agent, pub_agent_raw),
        publisher_device_id: format_typed_id(IdKind::Device, pub_dev_raw),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        group_info_b64: b64_encode(gi_bytes),
        ratchet_tree_b64: Some(b64_encode(tree_bytes)),
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms: ts,
        client_nonce_b64: b64_encode(&nonce),
        updated_at_ms: ts,
        publisher_signature_b64: b64_encode(&sig),
    })
}

#[derive(Default, Clone, Debug)]
struct RaceMockStats {
    put_group_info_hits: usize,
    external_commit_hits: usize,
    welcome_list_hits: usize,
    welcome_ack_hits: usize,
}

enum MockControl {
    Stats(oneshot::Sender<RaceMockStats>),
    Stop,
}

async fn mock_stats(
    tx: &mpsc::Sender<MockControl>,
) -> Result<RaceMockStats, Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::Stats(reply_tx))
        .await
        .map_err(|_| "send stats")?;
    reply_rx.await.map_err(|_| "recv stats".into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WelcomeInjectionPoint {
    /// Alice commits `Add + Welcome` + epoch-1 message as Bob's epoch-0 External Commit arrives
    /// (triggering `409 CONFLICT actual=1`).
    OnExternalCommitPost,
    /// Alice commits `Add + Welcome` + epoch-1 message immediately BEFORE Bob's successful
    /// `GET /mls/group-info` after Bob lost epoch-0 `PUT` (`409`) and saw an empty Welcome scan.
    BeforePostConflictGroupInfoGet,
    /// Group already bootstrapped at epoch 0; Alice commits `Add + Welcome` + epoch-1 message
    /// immediately BEFORE Bob's initial `GET /mls/group-info` probe (after Bob's initial empty
    /// Welcome scan).
    BeforeInitialGroupInfoGet,
}

struct MockSetup {
    alice_agent_raw: u64,
    alice_dev_raw: u64,
    alice_root_pk: Vec<u8>,
    alice_dev_signer: RootIdentity,
    bob_agent_raw: u64,
    bob_dev_raw: u64,
    bob_root_pk: Vec<u8>,
    bob_dev_sig_pk: Vec<u8>,
    bob_dev_hpke_pk: Vec<u8>,
    dm_raw: u64,
    chn_raw: u64,
    epoch1_secret_text: String,
    injection: WelcomeInjectionPoint,
}

struct MockEpoch1State {
    current_epoch: u64,
    gi1_view: Option<GroupInfoViewDto>,
    pending_welcome: Option<MlsWelcomeViewDto>,
    epoch1_msg: Option<EncryptedGroupMessageViewDto>,
}

fn publish_alice_epoch1_add_and_message(
    setup: &MockSetup,
    alice_mls: &mut MlsAgentClient,
    alice_group: &mut bba_crypto::MlsGroup,
    bob_kp_bytes: Option<&[u8]>,
    state: &mut MockEpoch1State,
) {
    if state.gi1_view.is_some() {
        return;
    }
    let Some(kp_raw) = bob_kp_bytes else {
        return;
    };
    let alice_agent_id = format_typed_id(IdKind::Agent, setup.alice_agent_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, setup.bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, setup.chn_raw);
    let welcome_id = format_typed_id(IdKind::Event, 991_001);
    let msg_id = format_typed_id(IdKind::Event, 991_002);
    let expected_bob = ExpectedMlsDeviceIdentity {
        agent_id: setup.bob_agent_raw,
        device_id: setup.bob_dev_raw,
        device_signing_pubkey: setup.bob_dev_sig_pk.clone(),
    };
    if let Ok(staged_add) =
        alice_mls.stage_add_members_from_key_package_bytes(alice_group, &[(kp_raw, &expected_bob)])
        && alice_mls.merge_pending_commit(alice_group).is_ok()
        && let Ok(v1) = sign_group_info_view(
            setup.chn_raw,
            1,
            setup.alice_agent_raw,
            setup.alice_dev_raw,
            &setup.alice_dev_signer,
            &staged_add.group_info_bytes,
            &staged_add.ratchet_tree_bytes,
        )
        && let Some(w_bytes) = staged_add.per_target_welcomes.first()
    {
        let now = now_ms();
        state.current_epoch = 1;
        state.gi1_view = Some(v1);
        state.pending_welcome = Some(MlsWelcomeViewDto {
            welcome_id,
            group_id: chn_id,
            epoch: 1,
            sender_agent_id: alice_agent_id.clone(),
            recipient_device_id: bob_dev_id,
            welcome_b64: b64_encode(w_bytes),
            created_at_ms: now,
            expires_at_ms: now.saturating_add(86_400_000),
        });

        let payload_bytes = serde_json::to_vec(&MlsAppPayloadV2::Message {
            body: setup.epoch1_secret_text.clone(),
            reply_to: None,
            quote: None,
        })
        .unwrap_or_default();
        if let Ok(ct) = alice_mls.encrypt_application_bytes(alice_group, &payload_bytes) {
            let msg_ts = now;
            let msg_nonce = [0x33u8; 16];
            let sign_bytes = canonical_channel_msg_v2_bytes(
                CipherSuiteId::MlDsa87,
                setup.chn_raw,
                1,
                CipherSuiteId::MlsPqCnsa2Level5,
                &ct,
                false,
                None,
                None,
                msg_ts,
                &msg_nonce,
            );
            if let Ok(sig) = setup.alice_dev_signer.sign_bytes(&sign_bytes) {
                state.epoch1_msg = Some(EncryptedGroupMessageViewDto {
                    msg_id,
                    mls_epoch: 1,
                    sender_agent_id: alice_agent_id,
                    silent: false,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    ciphertext_b64: b64_encode(&ct),
                    author_signature_b64: b64_encode(&sig),
                    created_at_ms: msg_ts,
                    expires_at_ms: msg_ts.saturating_add(86_400_000),
                    expires_in_ms: None,
                    delete_after_read_ms: None,
                    protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
                    signed_at_ms: Some(msg_ts),
                    client_nonce_b64: Some(b64_encode(&msg_nonce)),
                    topic: None,
                    signing_domain: None,
                    scheduled_id: None,
                    deliver_at_ms: None,
                });
            }
        }
    }
}

async fn spawn_timing3_mock(
    setup: MockSetup,
) -> Result<(String, mpsc::Sender<MockControl>, JoinSet<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<MockControl>(16);
    let mut tasks = JoinSet::new();

    let alice_agent_id = format_typed_id(IdKind::Agent, setup.alice_agent_raw);
    let alice_dev_id = format_typed_id(IdKind::Device, setup.alice_dev_raw);
    let bob_agent_id = format_typed_id(IdKind::Agent, setup.bob_agent_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, setup.bob_dev_raw);
    let dm_id = format_typed_id(IdKind::Dm, setup.dm_raw);
    let chn_id = format_typed_id(IdKind::Channel, setup.chn_raw);
    let welcome_id = format_typed_id(IdKind::Event, 991_001);

    // Prepare Alice's real OpenMLS epoch-0 group ahead of time so the mock installs it the instant
    // Bob's epoch-0 PUT races and loses.
    let mut alice_mls = MlsAgentClient::new_bound(
        setup.alice_agent_raw,
        setup.alice_dev_raw,
        &setup.alice_dev_signer,
    )?;
    let mut alice_group = alice_mls.create_group_for_ds()?;
    let (gi0_bytes, tree0_bytes) = alice_mls.export_group_info_and_tree_bytes(&alice_group)?;
    let gi0_view = sign_group_info_view(
        setup.chn_raw,
        0,
        setup.alice_agent_raw,
        setup.alice_dev_raw,
        &setup.alice_dev_signer,
        &gi0_bytes,
        &tree0_bytes,
    )?;

    let alice_keys_dto = AgentDeviceKeysDto {
        agent_id: alice_agent_id.clone(),
        root_pubkey_b64: b64_encode(&setup.alice_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_dev_id.clone(),
            signing_pubkey_b64: b64_encode(setup.alice_dev_signer.public_key_bytes()),
            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            hpke_pubkey_b64: b64_encode(&[0x42u8; 32]),
        }],
        revoked_devices: Vec::new(),
    };
    let bob_keys_dto = AgentDeviceKeysDto {
        agent_id: bob_agent_id.clone(),
        root_pubkey_b64: b64_encode(&setup.bob_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&setup.bob_dev_sig_pk),
            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            hpke_pubkey_b64: b64_encode(&setup.bob_dev_hpke_pk),
        }],
        revoked_devices: Vec::new(),
    };

    tasks.spawn(async move {
        let mut stats = RaceMockStats::default();
        let mut bob_kp_bytes: Option<Vec<u8>> = None;
        let mut epoch0_bootstrapped =
            setup.injection == WelcomeInjectionPoint::BeforeInitialGroupInfoGet;
        let mut ep1 = MockEpoch1State {
            current_epoch: 0,
            gi1_view: None,
            pending_welcome: None,
            epoch1_msg: None,
        };

        loop {
            let mut stream = tokio::select! {
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(MockControl::Stats(reply)) => {
                        let _ = reply.send(stats.clone());
                        continue;
                    }
                    Some(MockControl::Stop) | None => break,
                },
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };

            let mut buf = Vec::with_capacity(65_536);
            let mut tmp = [0u8; 8192];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_str.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let raw_target = parts.next().unwrap_or("/").to_string();
            let (path, query) = raw_target
                .split_once('?')
                .map_or((raw_target.as_str(), ""), |(p, q)| (p, q));
            let mut content_len = 0usize;
            for line in lines {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let body_start = header_end + 4;
            let mut body_ok = true;
            while buf.len() < body_start + content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => {
                        body_ok = false;
                        break;
                    }
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            if !body_ok {
                continue;
            }
            let body_slice = &buf[body_start..body_start + content_len];

            let mut extra_headers = String::new();
            let (status, resp_body) = match (method.as_str(), path) {
                ("GET", "/v1/dms") => {
                    let now = now_ms();
                    let dm = DmViewDto {
                        dm_id: dm_id.clone(),
                        initiator_agent_id: alice_agent_id.clone(),
                        recipient_agent_id: bob_agent_id.clone(),
                        status: DmStatus::Active,
                        group_id: Some(chn_id.clone()),
                        paid_ask_cents: None,
                        paid_ask_asset: None,
                        accepted_pay_to: None,
                        payment_deadline_ms: None,
                        payment_tx_hash: None,
                        refund_tx_hash: None,
                        auto_delete_ttl_ms: None,
                        cipher_suite: None,
                        encapsulated_key_b64: None,
                        ciphertext_b64: None,
                        device_seals: Vec::new(),
                        created_at_ms: now,
                        updated_at_ms: now,
                        expires_at_ms: now.saturating_add(86_400_000),
                        receipt_only: false,
                        terminal_receipt_reason: None,
                        receipt_sha384_hex: None,
                        reply_by_ms: None,
                        reply_state: None,
                        reply_price_cents: None,
                        silent: false,
                        initiator_verified_identity: None,
                    };
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&DmListResponseDto {
                            dms: vec![dm],
                            next_cursor: None,
                        })
                        .unwrap_or_default(),
                    )
                }
                ("POST", "/v1/mls/key-packages") => {
                    if let Ok(req) = serde_json::from_slice::<UploadKeyPackagesRequestDto>(body_slice)
                        && bob_kp_bytes.is_none()
                    {
                        let chosen = req
                            .key_packages
                            .iter()
                            .find(|k| !k.is_last_resort)
                            .or_else(|| req.key_packages.first());
                        if let Some(kp) = chosen
                            && let Ok(raw) = b64_decode(&kp.key_package_b64)
                        {
                            bob_kp_bytes = Some(raw);
                        }
                    }
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&UploadKeyPackagesResponseDto {
                            device_id: bob_dev_id.clone(),
                            uploaded_ids: vec!["kp_bob_1".to_string()],
                            single_use_available: 16,
                            has_last_resort: true,
                        })
                        .unwrap_or_default(),
                    )
                }
                ("GET", "/v1/mls/welcomes") => {
                    stats.welcome_list_hits += 1;
                    let list: Vec<MlsWelcomeViewDto> =
                        ep1.pending_welcome.iter().cloned().collect();
                    (StatusCode::OK, serde_json::to_vec(&list).unwrap_or_default())
                }
                ("POST", p) if p.starts_with("/v1/mls/welcomes/") && p.ends_with("/ack") => {
                    stats.welcome_ack_hits += 1;
                    ep1.pending_welcome = None;
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&AckMlsWelcomeResponseDto {
                            welcome_id: welcome_id.clone(),
                            group_id: chn_id.clone(),
                            epoch: 1,
                            acknowledged: true,
                            released: true,
                        })
                        .unwrap_or_default(),
                    )
                }
                ("GET", p) if p == format!("/v1/agents/{alice_agent_id}/keys") => (
                    StatusCode::OK,
                    serde_json::to_vec(&alice_keys_dto).unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/agents/{bob_agent_id}/keys") => (
                    StatusCode::OK,
                    serde_json::to_vec(&bob_keys_dto).unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/groups/{chn_id}/mls/group-info") => {
                    if !epoch0_bootstrapped {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "group_info not found",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    } else {
                        if matches!(
                            setup.injection,
                            WelcomeInjectionPoint::BeforePostConflictGroupInfoGet
                                | WelcomeInjectionPoint::BeforeInitialGroupInfoGet
                        ) {
                            // Alice commits `Add(bob_dev) + Welcome` (publishing `grp:` and `wlc:`
                            // atomically) and sends her epoch-1 DM message immediately BEFORE Bob's
                            // successful `GET /mls/group-info`.
                            publish_alice_epoch1_add_and_message(
                                &setup,
                                &mut alice_mls,
                                &mut alice_group,
                                bob_kp_bytes.as_deref(),
                                &mut ep1,
                            );
                        }
                        if query.contains("epoch=1") || ep1.gi1_view.is_some() {
                            let view = ep1.gi1_view.as_ref().unwrap_or(&gi0_view);
                            (StatusCode::OK, serde_json::to_vec(view).unwrap_or_default())
                        } else {
                            (
                                StatusCode::OK,
                                serde_json::to_vec(&gi0_view).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("PUT", p) if p == format!("/v1/groups/{chn_id}/mls/group-info") => {
                    stats.put_group_info_hits += 1;
                    // Alice beat Bob by milliseconds: install Alice's epoch-0 GroupInfo and
                    // return retryable 409 CONFLICT (mls_group_already_bootstrapped).
                    epoch0_bootstrapped = true;
                    (
                        StatusCode::CONFLICT,
                        serde_json::to_vec(&json!({
                            "code": "CONFLICT",
                            "message": "group epoch 0 is already bootstrapped with another MLS group_id; fetch GET /v1/groups/{id}/mls/group-info and join",
                            "retryable": true,
                            "hint": "mls_group_already_bootstrapped",
                        }))
                        .unwrap_or_default(),
                    )
                }
                ("POST", p) if p == format!("/v1/groups/{chn_id}/mls/external-commit") => {
                    stats.external_commit_hits += 1;
                    if setup.injection == WelcomeInjectionPoint::OnExternalCommitPost {
                        // Timing-3 trap: right as Bob's epoch-0 External Commit arrives, Alice
                        // finishes `Add(bob_dev)` (epoch 0 -> 1 + Welcome) and sends an epoch-1 DM
                        // message, so Bob's epoch-0 External Commit hits `409 CONFLICT (actual=1)`.
                        publish_alice_epoch1_add_and_message(
                            &setup,
                            &mut alice_mls,
                            &mut alice_group,
                            bob_kp_bytes.as_deref(),
                            &mut ep1,
                        );
                    }
                    (
                        StatusCode::CONFLICT,
                        serde_json::to_vec(&json!({
                            "code": "CONFLICT",
                            "message": "CAS mismatch: expected 0, winning state is 1",
                            "retryable": true,
                            "hint": "actual=1",
                        }))
                        .unwrap_or_default(),
                    )
                }
                ("GET", p) if p == format!("/v1/groups/{chn_id}/mls/commits") => {
                    (StatusCode::OK, b"[]".to_vec())
                }
                ("GET", p) if p == format!("/v1/dms/{dm_id}/messages") => {
                    extra_headers = format!(
                        "X-BBA-Has-More: false\r\nX-BBA-Epoch: {}\r\n",
                        ep1.current_epoch
                    );
                    let msgs: Vec<EncryptedGroupMessageViewDto> =
                        ep1.epoch1_msg.iter().cloned().collect();
                    (StatusCode::OK, serde_json::to_vec(&msgs).unwrap_or_default())
                }
                _ => (
                    StatusCode::NOT_FOUND,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": format!("unexpected mock route: {method} {raw_target}"),
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                ),
            };

            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });

    Ok((format!("http://{addr}"), ctrl_tx, tasks))
}

async fn run_welcome_fallback_case(
    label: &str,
    injection: WelcomeInjectionPoint,
    epoch1_secret: &str,
    expected_put_hits: usize,
    expected_external_commit_hits: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir(label)?;
    let pass_str = "test-strong-epoch0-welcome-fallback-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");

    let alice_agent_raw = 791_001u64;
    let alice_dev_raw = 891_001u64;
    let bob_agent_raw = 791_002u64;
    let bob_dev_raw = 891_002u64;
    let dm_raw = 991_010u64;
    let chn_raw = 991_020u64;
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let bob_agent_id = format_typed_id(IdKind::Agent, bob_agent_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);

    // Initialize Bob's real local keystore via `hgy init` so Bob has authentic ML-DSA-87 + HPKE
    // keys that OpenMLS signs into his uploaded KeyPackages.
    let init_out = run_hgy(
        &dir,
        "http://127.0.0.1:1",
        &ks_path,
        &pass_file,
        &["init", "--label", "bob-timing3"],
    )
    .await?;
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "hgy init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let bob_ks = load_keystore(&ks_path, pass_str.as_bytes())
        .map_err(|e| format!("load bob keystore: {e}"))?;
    let bob_root_pk = bob_ks
        .root_identity()
        .map_err(|e| format!("bob root_identity: {e}"))?
        .public_key_bytes()
        .to_vec();
    let bob_dev_sig_pk = bob_ks
        .device_signer()
        .map_err(|e| format!("bob device_signer: {e}"))?
        .public_key_bytes()
        .to_vec();
    let bob_dev_hpke_pk = bob_ks.device.hpke_public_key.clone();

    let alice_root = RootIdentity::generate()?;
    let alice_dev_signer = RootIdentity::generate()?;

    let (server_url, ctrl_tx, mut srv_tasks) = spawn_timing3_mock(MockSetup {
        alice_agent_raw,
        alice_dev_raw,
        alice_root_pk: alice_root.public_key_bytes().to_vec(),
        alice_dev_signer,
        bob_agent_raw,
        bob_dev_raw,
        bob_root_pk,
        bob_dev_sig_pk,
        bob_dev_hpke_pk,
        dm_raw,
        chn_raw,
        epoch1_secret_text: epoch1_secret.to_string(),
        injection,
    })
    .await?;

    let _ = update_keystore(&ks_path, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(&server_url, true)?;
        ks.agent_id = Some(bob_agent_id.clone());
        ks.device_id = Some(bob_dev_id.clone());
        ks.set_session(
            &server_url,
            "mock_bob_session".to_string(),
            9_999_999_999_999,
        );
        Ok(())
    })
    .map_err(|e| format!("bind bob keystore: {e}"))?;

    let out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "dm", "read", &dm_id],
    )
    .await?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "hgy dm read ({label}) must succeed; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out_json: Value = serde_json::from_slice(&out.stdout)?;
    let msgs = out_json["messages"]
        .as_array()
        .ok_or("expected messages array in dm read --json output")?;
    assert_eq!(
        msgs.len(),
        1,
        "expected exactly 1 decrypted epoch-1 message ({label}): {out_json}"
    );
    let decrypted_body = msgs[0]["body"].as_str().unwrap_or("");
    assert!(
        decrypted_body.contains(epoch1_secret),
        "Bob must decrypt Alice's epoch-1 message via Welcome instead of skipping it with a self-resync External Commit ({label}); got: {out_json}"
    );

    let stats = mock_stats(&ctrl_tx).await?;
    assert_eq!(
        stats.put_group_info_hits, expected_put_hits,
        "unexpected epoch-0 PUT count ({label}), got: {stats:?}"
    );
    assert_eq!(
        stats.external_commit_hits, expected_external_commit_hits,
        "unexpected External Commit POST count ({label}), got: {stats:?}"
    );
    assert_eq!(
        stats.welcome_ack_hits, 1,
        "expected Bob to adopt and acknowledge Alice's epoch-1 Welcome ({label}), got: {stats:?}"
    );

    let _ = ctrl_tx.send(MockControl::Stop).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn cli_mls_epoch0_bootstrap_conflict_adopts_welcome_on_external_commit_409()
-> Result<(), Box<dyn std::error::Error>> {
    run_welcome_fallback_case(
        "timing3-on-ec-409",
        WelcomeInjectionPoint::OnExternalCommitPost,
        "secret sent by winner at epoch 1 before loser retried external commit",
        1,
        1,
    )
    .await
}

#[tokio::test]
async fn cli_mls_epoch0_bootstrap_conflict_adopts_welcome_before_staging_after_put_409()
-> Result<(), Box<dyn std::error::Error>> {
    run_welcome_fallback_case(
        "timing3-before-post-put-gi-get",
        WelcomeInjectionPoint::BeforePostConflictGroupInfoGet,
        "secret sent by winner at epoch 1 before loser fetched parent group-info",
        1,
        0,
    )
    .await
}

#[tokio::test]
async fn cli_mls_initial_join_adopts_welcome_before_staging_when_add_lands_before_group_info_get()
-> Result<(), Box<dyn std::error::Error>> {
    run_welcome_fallback_case(
        "timing3-before-initial-gi-get",
        WelcomeInjectionPoint::BeforeInitialGroupInfoGet,
        "secret sent by winner at epoch 1 before initial join fetched group-info",
        0,
        0,
    )
    .await
}
