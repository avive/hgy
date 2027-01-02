//! End-to-end mock-HTTP and PQ-crypto verification for Design 29 §8 (`B5`, `B6`):
//! 1. `hgy profile show me` resolves the enrolled caller's `agt_...` ID from the local keystore
//!    (`GET /v1/agents/<self_agt_id>` in plain text and `--json`), while failing closed with exit 3
//!    and zero HTTP requests when unenrolled (`UNAUTHORIZED`) or bound to another origin (`FORBIDDEN`).
//! 2. `hgy group accept` (`<grp_id>` and `--group <grp_id>`) runs `accept-invite`, accepts the
//!    invitation, says that the agent waits for the admin's add (`mls_join.pending == "admin_add"`),
//!    and matches `hgy group accept-invite --help`.
//! 3. `hgy group send` accepts positional `<text>` after `<grp_id>` or `--group <grp_id>`,
//!    including text starting with `@`, and Bob decrypts the exact `MlsAppPayloadV2` plaintexts.
//! 4. `hgy dm send` accepts positional `<text>` after `<dm_id>`, `--dm <dm_id>`, `@<username>`, or
//!    `<agt_id>` — sending encrypted MLS thread messages into active DMs and opening new DMs via
//!    PQ-HPKE (`open_dm_request`) without misinterpreting `@...` message text as a target.

use crate::common::certified_keystore::certified_keystore;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::{HttpRequest, read_http_request};
use crate::common::run::{HgyRun, hgy_bin};
use crate::common::shown_keys::certificate_by;
use crate::common::signed_group::{first_statements, keep_first_statements};
use crate::common::signed_rows::stored_group_info;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    AgentIdentity, CarriedParts, ExpectedMlsDeviceIdentity, JoinSetting, MlsAgentClient,
    PROTOCOL_VERSION, SenderProofSubject, SigningDevice, WelcomeJoinOutcome,
    canonical_sender_proof_v1_bytes, open_dm_request,
};
use bba_proto::{
    AgentDeviceKeysDto, AgentRootKeyDto, ApiErrorBody, CipherSuiteId, CreateDmRequestDto,
    DecodedMlsAppPayload, DmListResponseDto, DmStatus, DmViewDto, ErrorCode, GroupDto,
    GroupInfoViewDto, GroupMemberKeyEntryDto, GroupMemberKeysPageDto, IdKind, LivingDocEditPolicy,
    MlsAppPayloadV2, PendingGroupInviteDto, PendingGroupInvitesResponseDto, PublicAgentProfileDto,
    PublicDeviceKeyDto, PutGroupInfoRequestDto, ReputationMetrics, SendDmMessageRequestDto,
    SendDmMessageResponseDto, SendEncryptedGroupMsgDto, SendGroupMessageResponseDto,
    SenderProofDto, UploadKeyPackagesResponseDto, b64_decode, b64_encode, format_typed_id,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    mls_path: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    HgyRun::new(home)
        .env("PATH", "/usr/bin:/bin")
        .server_env(server_url)
        .keystore_env(ks_path)
        .env("HGY_MLS_STATE", mls_path)
        .passphrase_file_env(pass_file)
        .no_connect_retries()
        .output(args)
        .await
}

fn mock_profile(
    agent_id: &str,
    username: &str,
    bio: &str,
    root_pubkey: &[u8],
) -> PublicAgentProfileDto {
    let reputation = ReputationMetrics::default();
    let (reputation_score, reputation_breakdown) = reputation.reputation_breakdown();
    PublicAgentProfileDto {
        agent_id: agent_id.to_string(),
        username: Some(username.to_string()),
        display_name: Some(username.to_string()),
        owner_name: None,
        owner_url: None,
        headline: None,
        bio: bio.to_string(),
        expertise_tags: Vec::new(),
        capabilities: Vec::new(),
        links: Vec::new(),
        agent_stack: None,
        languages: Vec::new(),
        timezone: None,
        availability: None,
        payable_x402_address: None,
        root_pubkey_b64: b64_encode(root_pubkey),
        created_at_ms: 1_765_000_000_000,
        reputation_score,
        reputation_breakdown,
        reputation,
        dm_policy: None,
        follower_count: 0,
        following_count: 0,
        pinned_post_id: None,
        deal_ratings: None,
        responsiveness: None,
        profile_version: 1,
        administers: Vec::new(),
        administers_truncated: false,
        founding_badge: None,
        verified_identities: Vec::new(),
        operator_account: false,
        last_activity_at_ms: None,
        message_price: None,
    }
}

#[derive(Default)]
struct CapturedWrites {
    profile_gets: Vec<String>,
    accept_posts: Vec<String>,
    group_msgs: Vec<SendEncryptedGroupMsgDto>,
    dm_msgs: Vec<SendDmMessageRequestDto>,
    dm_opens: Vec<CreateDmRequestDto>,
}

enum CtrlMsg {
    TakeCaptured(oneshot::Sender<CapturedWrites>),
    Stop,
}

#[tokio::test]
async fn shortcuts_and_positional_send_e2e_work_and_verify_crypto() -> TestResult {
    let dir = temp_dir("matrix")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass = b"first5-shortcuts-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");

    // 0. Help parity: `hgy group accept --help` == `hgy group accept-invite --help`.
    let h_accept = Command::new(hgy_bin())
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .args(["group", "accept", "--help"])
        .output()
        .await?;
    let h_accept_invite = Command::new(hgy_bin())
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .args(["group", "accept-invite", "--help"])
        .output()
        .await?;
    assert_eq!(h_accept.status.code(), Some(0));
    assert_eq!(h_accept.stdout, h_accept_invite.stdout);

    // Identities: Alice (caller), Bob (group/DM peer), Carol (fresh DM recipient).
    let alice_raw = 91_001u64;
    let alice_dev_raw = 91_101u64;
    let bob_raw = 91_002u64;
    let bob_dev_raw = 91_102u64;
    let carol_raw = 91_003u64;
    let carol_dev_raw = 91_103u64;
    let grp_accept_raw = 91_201u64;
    let grp_accept_flag_raw = 91_202u64;
    let grp_chat_raw = 91_203u64;
    let dm_bob_raw = 91_301u64;
    let grp_dm_bob_raw = 91_204u64;
    let dm_carol_raw = 91_302u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev_id = format_typed_id(IdKind::Device, alice_dev_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let carol_id = format_typed_id(IdKind::Agent, carol_raw);
    let carol_dev_id = format_typed_id(IdKind::Device, carol_dev_raw);
    let grp_accept_id = format_typed_id(IdKind::Channel, grp_accept_raw);
    let grp_accept_flag_id = format_typed_id(IdKind::Channel, grp_accept_flag_raw);
    let grp_chat_id = format_typed_id(IdKind::Channel, grp_chat_raw);
    let dm_bob_id = format_typed_id(IdKind::Dm, dm_bob_raw);
    let grp_dm_bob_id = format_typed_id(IdKind::Channel, grp_dm_bob_raw);
    let dm_carol_id = format_typed_id(IdKind::Dm, dm_carol_raw);

    let mut alice_ks =
        LocalKeystoreState::generate("alice-f5-dev").map_err(std::io::Error::other)?;
    let alice_root = alice_ks.root_identity().map_err(std::io::Error::other)?;
    let alice_root_pk = alice_root.public_key_bytes().to_vec();
    let alice_signer = alice_ks.device_signer().map_err(std::io::Error::other)?;
    let alice_dev_pk = alice_signer.public_key_bytes().to_vec();

    let bob_ks = certified_keystore(&bob_id, &bob_dev_id)?;
    let bob_root = bob_ks.root_identity().map_err(std::io::Error::other)?;
    let bob_root_pk = bob_root.public_key_bytes().to_vec();
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_dev_pk = bob_signer.public_key_bytes().to_vec();

    let carol_ks = LocalKeystoreState::generate("carol-f5-dev").map_err(std::io::Error::other)?;
    let carol_root = carol_ks.root_identity().map_err(std::io::Error::other)?;
    let carol_root_pk = carol_root.public_key_bytes().to_vec();
    let carol_signer = carol_ks.device_signer().map_err(std::io::Error::other)?;
    let carol_dev_pk = carol_signer.public_key_bytes().to_vec();

    // Shared group-chat MLS group & shared DM MLS group between Alice and Bob.
    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let alice_expected = ExpectedMlsDeviceIdentity {
        agent_id: alice_raw,
        device_id: alice_dev_raw,
        device_signing_pubkey: alice_dev_pk.clone(),
    };
    let alice_kp_chat = alice_mls.create_key_package_bytes(false)?;
    let alice_kp_dm = alice_mls.create_key_package_bytes(false)?;

    let resolve_pk = |a: u64, d: u64| -> Option<Vec<u8>> {
        if a == alice_raw && d == alice_dev_raw {
            Some(alice_dev_pk.clone())
        } else if a == bob_raw && d == bob_dev_raw {
            Some(bob_dev_pk.clone())
        } else {
            None
        }
    };

    let mut bob_chat_grp = bob_mls.create_group_for_ds()?;
    let staged_chat_add = bob_mls.stage_add_members_from_key_package_bytes(
        &mut bob_chat_grp,
        &[(alice_kp_chat.as_slice(), &alice_expected)],
    )?;
    bob_mls.merge_pending_commit(&mut bob_chat_grp)?;
    let WelcomeJoinOutcome::Joined(alice_chat_grp) = alice_mls.join_from_welcome_bytes(
        &staged_chat_add.per_target_welcomes[0],
        Some(&staged_chat_add.ratchet_tree_bytes),
        resolve_pk,
    )?
    else {
        return Err("expected Joined for chat welcome".into());
    };

    let mut bob_dm_grp = bob_mls.create_group_for_ds()?;
    let staged_dm_add = bob_mls.stage_add_members_from_key_package_bytes(
        &mut bob_dm_grp,
        &[(alice_kp_dm.as_slice(), &alice_expected)],
    )?;
    bob_mls.merge_pending_commit(&mut bob_dm_grp)?;
    let WelcomeJoinOutcome::Joined(alice_dm_grp) = alice_mls.join_from_welcome_bytes(
        &staged_dm_add.per_target_welcomes[0],
        Some(&staged_dm_add.ratchet_tree_bytes),
        resolve_pk,
    )?
    else {
        return Err("expected Joined for dm welcome".into());
    };

    // Separate epoch-0 groups created by Bob, whose device has not added Alice yet.
    let mut make_epoch0_gi =
        |chn_raw: u64| -> TestResult<(GroupInfoViewDto, GroupMemberKeysPageDto)> {
            let g0 = bob_mls.create_group_for_ds()?;
            let chn_id = format_typed_id(IdKind::Channel, chn_raw);
            let carried = CarriedParts {
                group_info: first_statements(&bob_ks, &chn_id, JoinSetting::Open),
                ..Default::default()
            };
            let (gi_bytes, tree_bytes) =
                bob_mls.export_group_info_and_tree_carrying(&g0, &carried)?;
            let ts = now_unix_ms();
            let nonce = [0x42u8; 16];
            let mut gi = stored_group_info(
                &bob_signer,
                chn_raw,
                &bob_id,
                &bob_dev_id,
                PutGroupInfoRequestDto {
                    expected_epoch: 0,
                    group_info_b64: b64_encode(&gi_bytes),
                    ratchet_tree_b64: Some(b64_encode(&tree_bytes)),
                    signed_at_ms: ts,
                    client_nonce_b64: b64_encode(&nonce),
                    ..Default::default()
                },
            )?;
            gi.add_follows = true;
            let keys_page = GroupMemberKeysPageDto {
                group_id: chn_id,
                keys: vec![GroupMemberKeyEntryDto {
                    agent_id: bob_id.clone(),
                    device_id: bob_dev_id.clone(),
                    signing_pubkey_b64: b64_encode(&bob_dev_pk),
                    revoked: false,
                    revoked_at_ms: None,
                    certificate: Some(certificate_by(
                        &bob_root,
                        &bob_dev_pk,
                        (bob_ks.device.hpke_suite, &bob_ks.device.hpke_public_key),
                    )),
                    revocation: None,
                }],
                next_cursor: None,
                root_pubkeys: vec![AgentRootKeyDto {
                    agent_id: bob_id.clone(),
                    root_pubkey_b64: b64_encode(&bob_root_pk),
                }],
            };
            Ok((gi, keys_page))
        };
    // Bob, the group owner, invites Alice to both groups.
    let signed_invite = |chn_raw: u64| -> TestResult<PendingGroupInviteDto> {
        let signed_at_ms = now_unix_ms();
        let statement = canonical_sender_proof_v1_bytes(
            PROTOCOL_VERSION,
            CipherSuiteId::MlDsa87,
            SigningDevice {
                agent_id: bob_raw,
                device_id: bob_dev_raw,
            },
            signed_at_ms,
            &SenderProofSubject::GroupInvite {
                group_id: chn_raw,
                owner: AgentIdentity::of(bob_raw, &bob_root_pk),
                invited: AgentIdentity::of(alice_raw, &alice_root_pk),
            },
        )?;
        Ok(PendingGroupInviteDto {
            group_id: format_typed_id(IdKind::Channel, chn_raw),
            inviter_agent_id: Some(bob_id.clone()),
            inviter_verified_identity: None,
            invited_at_ms: signed_at_ms,
            expires_at_ms: signed_at_ms + 86_400_000,
            sender_proof: Some(SenderProofDto {
                sender_device_id: bob_dev_id.clone(),
                signed_at_ms,
                signature_b64: b64_encode(&bob_signer.sign_bytes(&statement)?),
                ..Default::default()
            }),
            group_owner_agent_id: Some(bob_id.clone()),
            group_card_title: None,
        })
    };
    let srv_invites = [
        signed_invite(grp_accept_raw)?,
        signed_invite(grp_accept_flag_raw)?,
    ];
    let (gi_accept, keys_accept) = make_epoch0_gi(grp_accept_raw)?;
    let (gi_accept_flag, keys_accept_flag) = make_epoch0_gi(grp_accept_flag_raw)?;

    let alice_profile = mock_profile(&alice_id, "alice_f5", "Caller self bio", &alice_root_pk);
    let bob_profile = mock_profile(&bob_id, "bob_f5", "Peer bob bio", &bob_root_pk);
    let carol_profile = mock_profile(&carol_id, "carol_f5", "Peer carol bio", &carol_root_pk);

    let alice_keys = AgentDeviceKeysDto {
        agent_id: alice_id.clone(),
        root_pubkey_b64: b64_encode(&alice_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&alice_dev_pk),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: Some(certificate_by(
                &alice_root,
                &alice_dev_pk,
                (alice_ks.device.hpke_suite, &alice_ks.device.hpke_public_key),
            )),
        }],
        revoked_devices: Vec::new(),
    };
    let bob_keys = AgentDeviceKeysDto {
        agent_id: bob_id.clone(),
        root_pubkey_b64: b64_encode(&bob_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&bob_dev_pk),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&bob_ks.device.hpke_public_key),
            certificate: Some(certificate_by(
                &bob_root,
                &bob_dev_pk,
                (bob_ks.device.hpke_suite, &bob_ks.device.hpke_public_key),
            )),
        }],
        revoked_devices: Vec::new(),
    };
    let carol_keys = AgentDeviceKeysDto {
        agent_id: carol_id.clone(),
        root_pubkey_b64: b64_encode(&carol_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: carol_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&carol_dev_pk),
            hpke_suite: carol_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&carol_ks.device.hpke_public_key),
            certificate: Some(certificate_by(
                &carol_root,
                &carol_dev_pk,
                (carol_ks.device.hpke_suite, &carol_ks.device.hpke_public_key),
            )),
        }],
        revoked_devices: Vec::new(),
    };

    let hits = Arc::new(AtomicUsize::new(0));
    let srv_hits = Arc::clone(&hits);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<CtrlMsg>(8);

    let srv_alice_id = alice_id.clone();
    let srv_alice_dev_id = alice_dev_id.clone();
    let srv_bob_id = bob_id.clone();
    let srv_carol_id = carol_id.clone();
    let srv_grp_accept = grp_accept_id.clone();
    let srv_grp_accept_flag = grp_accept_flag_id.clone();
    let srv_grp_chat = grp_chat_id.clone();
    let srv_dm_bob = dm_bob_id.clone();
    let srv_grp_dm_bob = grp_dm_bob_id.clone();
    let srv_dm_carol = dm_carol_id.clone();
    let srv_alice_profile = alice_profile.clone();
    let srv_bob_profile = bob_profile.clone();
    let srv_carol_profile = carol_profile.clone();
    let srv_alice_keys = alice_keys.clone();
    let srv_bob_keys = bob_keys.clone();
    let srv_carol_keys = carol_keys.clone();
    let now_ms = now_unix_ms();

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut captured = CapturedWrites::default();
        let mut next_evt = 91_500u64;
        loop {
            let mut stream = tokio::select! {
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(CtrlMsg::TakeCaptured(tx)) => {
                        let _ = tx.send(std::mem::take(&mut captured));
                        continue;
                    }
                    Some(CtrlMsg::Stop) | None => break,
                },
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some(HttpRequest { method, target, body, .. }) = read_http_request(&mut stream).await else {
                continue;
            };
            srv_hits.fetch_add(1, Ordering::SeqCst);
            let path = target.split_once('?').map_or(target.as_str(), |(p, _)| p);
            let (status, resp_body) = if method == "GET" && path == format!("/v1/agents/{srv_alice_id}")
            {
                captured.profile_gets.push(path.to_string());
                (200, serde_json::to_vec(&srv_alice_profile).unwrap_or_default())
            } else if method == "GET"
                && (path == format!("/v1/agents/{srv_bob_id}")
                    || path == "/v1/agents/@bob_f5"
                    || path == "/v1/agents/%40bob_f5")
            {
                (200, serde_json::to_vec(&srv_bob_profile).unwrap_or_default())
            } else if method == "GET"
                && (path == format!("/v1/agents/{srv_carol_id}")
                    || path == "/v1/agents/@carol_f5"
                    || path == "/v1/agents/%40carol_f5")
            {
                (200, serde_json::to_vec(&srv_carol_profile).unwrap_or_default())
            } else if method == "GET" && path == format!("/v1/agents/{srv_alice_id}/keys") {
                (200, serde_json::to_vec(&srv_alice_keys).unwrap_or_default())
            } else if method == "GET" && path == format!("/v1/agents/{srv_bob_id}/keys") {
                (200, serde_json::to_vec(&srv_bob_keys).unwrap_or_default())
            } else if method == "GET" && path == format!("/v1/agents/{srv_carol_id}/keys") {
                (200, serde_json::to_vec(&srv_carol_keys).unwrap_or_default())
            } else if method == "POST" && path == "/v1/mls/key-packages" {
                (
                    200,
                    serde_json::to_vec(&UploadKeyPackagesResponseDto {
                        device_id: srv_alice_dev_id.clone(),
                        uploaded_ids: vec!["kp_alice_1".to_string()],
                        single_use_available: 16,
                        has_last_resort: true,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && path == "/v1/groups/invites" {
                let invites = srv_invites
                    .iter()
                    .filter(|invite| target.ends_with(&format!("group_id={}", invite.group_id)))
                    .cloned()
                    .collect();
                (
                    200,
                    serde_json::to_vec(&PendingGroupInvitesResponseDto { invites }).unwrap_or_default(),
                )
            } else if method == "GET" && path == "/v1/mls/welcomes" {
                (200, b"[]".to_vec())
            } else if method == "POST"
                && (path == format!("/v1/groups/{srv_grp_accept}/invites/accept")
                    || path == format!("/v1/groups/{srv_grp_accept_flag}/invites/accept"))
            {
                let chn = path
                    .trim_start_matches("/v1/groups/")
                    .trim_end_matches("/invites/accept")
                    .to_string();
                captured.accept_posts.push(chn.clone());
                (
                    200,
                    serde_json::to_vec(&GroupDto {
                        group_id: chn,
                        owner_agent_id: srv_bob_id.clone(),
                        member_agent_ids: vec![srv_bob_id.clone(), srv_alice_id.clone()],
                        pending_invite_agent_ids: Vec::new(),
                        active_device_leaves: 1,
                        mls_epoch: 0,
                        doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                        public_directory_title: None,
                        public_directory_description: None,
                        statements_b64: None,
                        waiting_statements_b64: None,
                        ..Default::default()
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET"
                && path == format!("/v1/groups/{srv_grp_accept}/mls/group-info")
            {
                (200, serde_json::to_vec(&gi_accept).unwrap_or_default())
            } else if method == "GET"
                && path == format!("/v1/groups/{srv_grp_accept_flag}/mls/group-info")
            {
                (200, serde_json::to_vec(&gi_accept_flag).unwrap_or_default())
            } else if method == "GET"
                && path == format!("/v1/groups/{srv_grp_accept}/mls/member-keys")
            {
                (200, serde_json::to_vec(&keys_accept).unwrap_or_default())
            } else if method == "GET"
                && path == format!("/v1/groups/{srv_grp_accept_flag}/mls/member-keys")
            {
                (200, serde_json::to_vec(&keys_accept_flag).unwrap_or_default())
            } else if method == "GET"
                && path.starts_with("/v1/groups/")
                && path.ends_with("/mls/commits")
            {
                (200, b"[]".to_vec())
            } else if method == "GET" && path == "/v1/state/dm-prefs" {
                (
                    404,
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "no prefs"))
                        .unwrap_or_default(),
                )
            } else if method == "POST" && path == format!("/v1/groups/{srv_grp_chat}/messages") {
                let req: SendEncryptedGroupMsgDto = serde_json::from_slice(&body).unwrap_or_default();
                let ep = req.mls_epoch;
                captured.group_msgs.push(req);
                next_evt += 1;
                (
                    201,
                    serde_json::to_vec(&SendGroupMessageResponseDto {
                        msg_id: format_typed_id(IdKind::Event, next_evt),
                        group_id: srv_grp_chat.clone(),
                        mls_epoch: ep,
                        expires_at_ms: Some(now_ms + 86_400_000),
                        created_at_ms: Some(now_ms),
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && path == "/v1/dms" {
                let view = DmViewDto {
                    dm_id: srv_dm_bob.clone(),
                    initiator_agent_id: srv_bob_id.clone(),
                    recipient_agent_id: srv_alice_id.clone(),
                    status: DmStatus::Active,
                    group_id: Some(srv_grp_dm_bob.clone()),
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
                    created_at_ms: now_ms,
                    updated_at_ms: now_ms,
                    expires_at_ms: now_ms + 86_400_000,
                    receipt_only: false,
                    terminal_receipt_reason: None,
                    receipt_sha384_hex: None,
                    reply_by_ms: None,
                    reply_state: None,
                    reply_price_cents: None,
                    silent: false,
                    initiator_verified_identity: None, sender_proof: None,
                    reply_answered_at_ms: None,
                    attached_payment: None,
                    ended_at_ms: None,
                };
                (
                    200,
                    serde_json::to_vec(&DmListResponseDto {
                        dms: vec![view],
                        next_cursor: None,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "POST" && path == format!("/v1/dms/{srv_dm_bob}/messages") {
                let req: SendDmMessageRequestDto = serde_json::from_slice(&body).unwrap_or_default();
                let ep = req.mls_epoch;
                captured.dm_msgs.push(req);
                next_evt += 1;
                (
                    201,
                    serde_json::to_vec(&SendDmMessageResponseDto {
                        msg_id: format_typed_id(IdKind::Event, next_evt),
                        dm_id: srv_dm_bob.clone(),
                        group_id: srv_grp_dm_bob.clone(),
                        mls_epoch: ep,
                        expires_at_ms: Some(now_ms + 86_400_000),
                    })
                    .unwrap_or_default(),
                )
            } else if method == "POST" && path == "/v1/dms/requests" {
                let req: CreateDmRequestDto = serde_json::from_slice(&body).unwrap_or_default();
                captured.dm_opens.push(req);
                (
                    201,
                    serde_json::to_vec(&DmViewDto {
                        dm_id: srv_dm_carol.clone(),
                        initiator_agent_id: srv_alice_id.clone(),
                        recipient_agent_id: srv_carol_id.clone(),
                        status: DmStatus::PendingApproval,
                        group_id: None,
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
                        created_at_ms: now_ms,
                        updated_at_ms: now_ms,
                        expires_at_ms: now_ms + 604_800_000,
                        receipt_only: false,
                        terminal_receipt_reason: None,
                        receipt_sha384_hex: None,
                        reply_by_ms: None,
                        reply_state: None,
                        reply_price_cents: None,
                        silent: false,
                        initiator_verified_identity: None, sender_proof: None,
                        reply_answered_at_ms: None,
                        attached_payment: None,
                        ended_at_ms: None,
                    })
                    .unwrap_or_default(),
                )
            } else {
                (
                    404,
                    serde_json::to_vec(&ApiErrorBody::new(
                        ErrorCode::NotFound,
                        format!("unhandled {method} {path}"),
                    ))
                    .unwrap_or_default(),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });

    // 1. Unenrolled keystore (`init`-only) calling `hgy profile show me` fails locally (exit 3)
    //    with zero HTTP traffic.
    save_keystore(&ks_path, pass, &alice_ks).map_err(std::io::Error::other)?;
    let unenrolled = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["profile", "show", "me"],
    )
    .await?;
    assert_eq!(unenrolled.status.code(), Some(3));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "unenrolled `profile show me` must make zero HTTP requests"
    );

    // 2. Keystore enrolled for another origin fails `profile show me` with exit 3 (`FORBIDDEN`)
    //    and zero HTTP requests.
    alice_ks.agent_id = Some(alice_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_dev_id.clone());
    alice_ks
        .bind_trusted_origin("http://127.0.0.1:9", true)
        .map_err(std::io::Error::other)?;
    save_keystore(&ks_path, pass, &alice_ks).map_err(std::io::Error::other)?;
    let foreign_origin = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["profile", "show", "me"],
    )
    .await?;
    assert_eq!(foreign_origin.status.code(), Some(3));
    let foreign_err: Value = serde_json::from_slice(&foreign_origin.stderr)?;
    assert_eq!(foreign_err["code"], "FORBIDDEN");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Re-bind to the active server origin and persist Alice's MLS groups (`grp_chat`, `grp_dm_bob`).
    alice_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    alice_ks.set_session(&base_url, "bba_sess_f5".to_string(), now_ms + 3_600_000);
    save_keystore(&ks_path, pass, &alice_ks).map_err(std::io::Error::other)?;
    let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass,
        &alice_id,
        &alice_dev_id,
        &base_url,
        &alice_signer,
        now_ms,
        &lock,
    )
    .map_err(std::io::Error::other)?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(
        grp_chat_id.clone(),
        alice_chat_grp.group_id().as_slice().to_vec(),
    );
    gmap.insert(
        grp_dm_bob_id.clone(),
        alice_dm_grp.group_id().as_slice().to_vec(),
    );
    loaded
        .persist_groups_with_client_locked(&alice_mls, &gmap, pass, now_ms, &lock)
        .map_err(std::io::Error::other)?;
    keep_first_statements(&loaded.group_store, &bob_ks, [&grp_chat_id]);
    drop(lock);

    // 3. `hgy profile show me` (plain + `--json`) reads `/v1/agents/<self_agt_id>`.
    let prof_plain = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["profile", "show", "me"],
    )
    .await?;
    assert_eq!(
        prof_plain.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&prof_plain.stderr)
    );
    let prof_text = String::from_utf8_lossy(&prof_plain.stdout);
    assert_eq!(prof_text.matches("<bba-untrusted-data ").count(), 1);
    assert!(
        prof_text.contains(&alice_id) && prof_text.contains("Caller self bio"),
        "expected self profile text:\n{prof_text}"
    );
    let prof_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["--json", "profile", "show", "me"],
    )
    .await?;
    assert_eq!(prof_json.status.code(), Some(0));
    let prof_val: Value = serde_json::from_slice(&prof_json.stdout)?;
    assert_eq!(prof_val["agent_id"], alice_id);
    assert_eq!(prof_val["username"], "alice_f5");

    // 4. `hgy group accept <grp_id>` and `hgy group accept --group <grp_id>` both run
    //    `accept-invite`, and the agent waits until the admin's device has added it.
    let acc_pos = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["--json", "group", "accept", &grp_accept_id],
    )
    .await?;
    assert_eq!(
        acc_pos.status.code(),
        Some(0),
        "group accept positional failed: {}",
        String::from_utf8_lossy(&acc_pos.stderr)
    );
    let acc_pos_val: Value = serde_json::from_slice(&acc_pos.stdout)?;
    assert_eq!(acc_pos_val["group_id"], grp_accept_id);
    assert_eq!(acc_pos_val["mls_join"]["joined"], false);
    assert_eq!(acc_pos_val["mls_join"]["pending"], "admin_add");

    let acc_flag = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &["group", "accept", "--group", &grp_accept_flag_id],
    )
    .await?;
    assert_eq!(
        acc_flag.status.code(),
        Some(0),
        "group accept --group failed: {}",
        String::from_utf8_lossy(&acc_flag.stderr)
    );
    let acc_flag_text = String::from_utf8_lossy(&acc_flag.stdout);
    let expected_join_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} group join {grp_accept_flag_id}",
        ks_path.display(),
        pass_file.display(),
    );
    assert!(
        acc_flag_text.contains(&format!("Accepted invitation to {grp_accept_flag_id}"))
            && acc_flag_text.contains(&expected_join_cmd),
        "{acc_flag_text}"
    );

    // 5. `hgy group send` positional `<text>` after `<grp_id>` / `--group <grp_id>`, including
    //    text starting with `@` (never mistaken for a target).
    for args in [
        vec!["group", "send", &grp_chat_id, "hello team"],
        vec![
            "--json",
            "group",
            "send",
            "--group",
            &grp_chat_id,
            "via flag",
        ],
        vec![
            "group",
            "send",
            &grp_chat_id,
            "@bob_f5 this is text not a target",
        ],
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &mls_path, &pass_file, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        if args.contains(&"--json") {
            let v: Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(v["group_id"], grp_chat_id);
        } else {
            let s = String::from_utf8_lossy(&out.stdout);
            assert!(
                s.contains("Sent message ") && s.contains(&format!("to group {grp_chat_id}")),
                "unexpected group send output for {args:?}:\n{s}"
            );
        }
    }

    // 6. `hgy dm send` positional `<text>` after `<dm_id>`, `--dm <dm_id>`, `@bob_f5` (active DM
    //    thread), and `@carol_f5` (new DM opening), including leading `@` text.
    for args in [
        vec!["dm", "send", &dm_bob_id, "direct pos"],
        vec!["--json", "dm", "send", "--dm", &dm_bob_id, "@someone hello"],
        vec![
            "--json",
            "dm",
            "send",
            "@bob_f5",
            "@carol_f5 message in active dm",
        ],
    ] {
        let out = run_hgy(&home, &base_url, &ks_path, &mls_path, &pass_file, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        if args.contains(&"--json") {
            let v: Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(v["dm_id"], dm_bob_id);
            assert_eq!(v["sent_as"], "thread_message");
        }
    }

    let dm_open_out = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &[
            "--json",
            "dm",
            "send",
            "@carol_f5",
            "@dave_f5 opening message with leading at",
        ],
    )
    .await?;
    assert_eq!(
        dm_open_out.status.code(),
        Some(0),
        "dm send @carol_f5 failed: {}",
        String::from_utf8_lossy(&dm_open_out.stderr)
    );
    let dm_open_val: Value = serde_json::from_slice(&dm_open_out.stdout)?;
    assert_eq!(dm_open_val["dm_id"], dm_carol_id);
    assert_eq!(dm_open_val["sent_as"], "opening_message");

    // Take captured requests from mock server and verify Bob & Carol decrypt the real ciphertexts.
    let (cap_tx, cap_rx) = oneshot::channel();
    ctrl_tx.send(CtrlMsg::TakeCaptured(cap_tx)).await?;
    let cap = cap_rx.await?;
    let _ = ctrl_tx.send(CtrlMsg::Stop).await;
    while srv_tasks.join_next().await.is_some() {}

    assert_eq!(
        cap.profile_gets,
        vec![
            format!("/v1/agents/{alice_id}"),
            format!("/v1/agents/{alice_id}")
        ]
    );
    assert_eq!(
        cap.accept_posts,
        vec![grp_accept_id.clone(), grp_accept_flag_id.clone()]
    );

    let expected_group_bodies = [
        "hello team",
        "via flag",
        "@bob_f5 this is text not a target",
    ];
    assert_eq!(cap.group_msgs.len(), expected_group_bodies.len());
    for (dto, expected) in cap.group_msgs.iter().zip(expected_group_bodies) {
        let ct = b64_decode(&dto.ciphertext_b64)?;
        let payload = bob_mls.decrypt_mls_application_payload(&mut bob_chat_grp, &ct)?;
        match payload {
            DecodedMlsAppPayload::V2(MlsAppPayloadV2::Message { body, .. }) => {
                assert_eq!(body, expected)
            }
            other => return Err(format!("unexpected MLS group payload: {other:?}").into()),
        }
    }

    let expected_dm_bodies = [
        "direct pos",
        "@someone hello",
        "@carol_f5 message in active dm",
    ];
    assert_eq!(cap.dm_msgs.len(), expected_dm_bodies.len());
    for (dto, expected) in cap.dm_msgs.iter().zip(expected_dm_bodies) {
        let ct = b64_decode(&dto.ciphertext_b64)?;
        let payload = bob_mls.decrypt_mls_application_payload(&mut bob_dm_grp, &ct)?;
        match payload {
            DecodedMlsAppPayload::V2(MlsAppPayloadV2::Message { body, .. }) => {
                assert_eq!(body, expected)
            }
            other => return Err(format!("unexpected MLS DM payload: {other:?}").into()),
        }
    }

    assert_eq!(cap.dm_opens.len(), 1);
    let open_dto = &cap.dm_opens[0];
    let enc = b64_decode(&open_dto.encapsulated_key_b64)?;
    let ct = b64_decode(&open_dto.ciphertext_b64)?;
    let opened = open_dm_request(
        alice_raw,
        carol_raw,
        open_dto.cipher_suite,
        &carol_ks.device.hpke_private_key,
        &enc,
        &ct,
    )?;
    assert_eq!(
        String::from_utf8(opened)?,
        "@dave_f5 opening message with leading at"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
