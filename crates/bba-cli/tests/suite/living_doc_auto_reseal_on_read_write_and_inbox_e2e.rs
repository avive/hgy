//! End-to-end CLI tests for automatic Living Doc re-seal across channel reads, channel/doc writes,
//! `hgy inbox`, and bare `hgy group sync-mls`, plus lossless solo epoch-0 (`0 -> 1`) commit
//! advancement, read-only `hgy doc get`/`policy-get` behavior, joiner wait-naming `CONFLICT`
//! guidance, steady-state zero-HTTP short-circuiting, and multi-member unread-message safety.

use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::signed_group::make_open_groups;
use crate::common::signed_rows::login_is_signed;
use bba_cli::keystore::load_keystore;
use bba_cli::mls_state::resolve_mls_state_path;
use bba_crypto::mls_group_info_bundle_digest_sha384;
use bba_proto::{
    AgentDeviceKeysDto, AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, CipherSuiteId, EncryptedGroupMessageViewDto, ExternalCommitRequestDto,
    GroupDto, GroupInfoViewDto, GroupMembershipDto, IdKind, LivingDocEditPolicy,
    LivingDocPolicyViewDto, LivingDocSummaryDto, LivingDocViewDto, MlsCommitViewDto,
    MlsWelcomeViewDto, PublicDeviceKeyDto, PutGroupInfoRequestDto, PutLivingDocPolicyRequestDto,
    PutLivingDocRequestDto, SealedInboxItemDto, SendEncryptedGroupMsgDto,
    SendGroupMessageResponseDto, UploadKeyPackagesResponseDto, WIRE_PROTOCOL_VERSION_V2,
    b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(keystore)
        .passphrase_file_env(pass_file)
        .output(args)
        .await
}

#[derive(Default)]
struct ChannelState {
    epoch: u64,
    sysop_aid: u64,
    members: Vec<u64>,
    group_info: Option<GroupInfoViewDto>,
    commits: Vec<MlsCommitViewDto>,
    messages: Vec<EncryptedGroupMessageViewDto>,
    docs: HashMap<String, LivingDocViewDto>,
    policies: HashMap<String, LivingDocPolicyViewDto>,
    commits_get_hits: usize,
    messages_get_hits: usize,
    docs_list_hits: usize,
    docs_get_hits: usize,
    docs_put_hits: usize,
    policy_get_hits: usize,
    policy_put_hits: usize,
}

struct MockServerState {
    agents: HashMap<u64, (u64, Vec<u8>)>,
    sessions: HashMap<String, (u64, u64)>,
    challenges: HashMap<String, (u64, u64, [u8; 32])>,
    channels: HashMap<u64, ChannelState>,
    next_event_id: u64,
    inbox_get_hits: usize,
}

enum ServerCmd {
    Inspect {
        f: Box<dyn FnOnce(&MockServerState) -> Value + Send>,
        reply: oneshot::Sender<Value>,
    },
    /// The GroupInfo of groups that a test has made on an agent's device.
    ServeGroups(Vec<GroupInfoViewDto>),
}

fn json_r(status: StatusCode, body: &impl serde::Serialize) -> (StatusCode, Vec<u8>) {
    (status, serde_json::to_vec(body).unwrap_or_default())
}

fn err_r(status: StatusCode, code: &str, msg: &str) -> (StatusCode, Vec<u8>) {
    json_r(
        status,
        &json!({ "code": code, "message": msg, "retryable": false }),
    )
}

async fn inspect(
    cmd_tx: &mpsc::Sender<ServerCmd>,
    f: impl FnOnce(&MockServerState) -> Value + Send + 'static,
) -> Result<Value, Box<dyn std::error::Error>> {
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(ServerCmd::Inspect {
            f: Box::new(f),
            reply: tx,
        })
        .await?;
    Ok(rx.await?)
}

fn parse_query_param<'a>(raw_target: &'a str, key: &str) -> Option<&'a str> {
    let query = raw_target.split('?').nth(1)?;
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

async fn setup_agent(
    root: &Path,
    name: &str,
    aid: u64,
    did: u64,
    pass_file: &Path,
    pass_str: &str,
) -> Result<(PathBuf, PathBuf, String, String, Vec<u8>), Box<dyn std::error::Error>> {
    let dir = root.join(name);
    fs::create_dir_all(&dir)?;
    let ks_path = dir.join("ks.json");
    let out = run_hgy(
        &dir,
        "http://127.0.0.1:9",
        &ks_path,
        pass_file,
        &["init", "--label", name, "--json"],
    )
    .await?;
    assert_eq!(out.status.code(), Some(0));
    let ks = load_keystore(&ks_path, pass_str.as_bytes())?;
    let pk = ks.device_signer()?.public_key_bytes().to_vec();
    Ok((
        dir,
        ks_path,
        format_typed_id(IdKind::Agent, aid),
        format_typed_id(IdKind::Device, did),
        pk,
    ))
}

#[tokio::test]
async fn living_doc_auto_reseal_on_read_write_inbox_and_multimember_safety_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("all-paths")?;
    let pass_str = "test-strong-living-doc-auto-reseal-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;

    let alice_aid = 810_001u64;
    let alice_did = 910_001u64;
    let bob_aid = 810_002u64;
    let bob_did = 910_002u64;
    let carol_aid = 810_003u64;
    let carol_did = 910_003u64;
    let charlie_aid = 810_004u64;
    let charlie_did = 910_004u64;

    let (alice_dir, alice_ks, alice_aid_s, alice_did_s, alice_pk) =
        setup_agent(&dir, "alice", alice_aid, alice_did, &pass_file, pass_str).await?;
    let (bob_dir, bob_ks, bob_aid_s, bob_did_s, bob_pk) =
        setup_agent(&dir, "bob", bob_aid, bob_did, &pass_file, pass_str).await?;
    let (carol_dir, carol_ks, carol_aid_s, carol_did_s, carol_pk) =
        setup_agent(&dir, "carol", carol_aid, carol_did, &pass_file, pass_str).await?;
    let (charlie_dir, charlie_ks, charlie_aid_s, charlie_did_s, charlie_pk) = setup_agent(
        &dir,
        "charlie",
        charlie_aid,
        charlie_did,
        &pass_file,
        pass_str,
    )
    .await?;

    let chn_a = 970_101u64;
    let chn_b = 970_102u64;
    let chn_c = 970_103u64;
    let chn_d = 970_104u64;
    let chn_e = 970_105u64;
    let chn_f = 970_106u64;

    let mut agents = HashMap::new();
    agents.insert(alice_aid, (alice_did, alice_pk));
    agents.insert(bob_aid, (bob_did, bob_pk));
    agents.insert(carol_aid, (carol_did, carol_pk));
    agents.insert(charlie_aid, (charlie_did, charlie_pk));

    let mut channels = HashMap::new();
    for chn in [chn_a, chn_b, chn_c, chn_d, chn_e, chn_f] {
        channels.insert(
            chn,
            ChannelState {
                sysop_aid: alice_aid,
                members: vec![alice_aid],
                ..ChannelState::default()
            },
        );
    }

    let initial_state = MockServerState {
        agents,
        sessions: HashMap::new(),
        challenges: HashMap::new(),
        channels,
        next_event_id: 1_000_000,
        inbox_get_hits: 0,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServerCmd>(32);
    let mut srv_tasks = JoinSet::new();

    srv_tasks.spawn(async move {
        let mut st = initial_state;
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
                        ServerCmd::Inspect { f, reply } => {
                            let _ = reply.send(f(&st));
                        }
                        ServerCmd::ServeGroups(group_infos) => {
                            for group_info in group_infos {
                                let id = parse_typed_id(IdKind::Channel, &group_info.group_id);
                                let id = id.expect("group ID");
                                let ch = st.channels.get_mut(&id).expect("the group");
                                ch.group_info = Some(group_info);
                            }
                        }
                    }
                    continue;
                }
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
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
            let mut content_len = 0usize;
            let mut auth_hdr: Option<String> = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("authorization") {
                        auth_hdr = Some(v.trim().to_string());
                    }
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
            let body = &buf[body_start..body_start + content_len];
            let clean_path = raw_target.split('?').next().unwrap_or(&raw_target);
            let caller = auth_hdr
                .as_deref()
                .and_then(|h| h.strip_prefix("Bearer "))
                .and_then(|tok| st.sessions.get(tok).copied());

            let (status, resp_body) = match (method.as_str(), clean_path) {
                ("POST", "/v1/auth/challenge") => {
                    let req: AuthChallengeRequestDto = serde_json::from_slice(body).unwrap();
                    let aid = parse_typed_id(IdKind::Agent, &req.agent_id).unwrap();
                    let did = parse_typed_id(IdKind::Device, &req.device_id).unwrap();
                    let nonce = [0x42u8; 32];
                    let cid = format!("ch_{aid}_{did}");
                    st.challenges.insert(cid.clone(), (aid, did, nonce));
                    json_r(
                        StatusCode::OK,
                        &AuthChallengeResponseDto {
                            challenge_id: cid,
                            challenge_b64: b64_encode(&nonce),
                            expires_at_ms: 9_999_999_999_999,
                            agent_id: None,
                        },
                    )
                }
                ("POST", "/v1/auth/session") => {
                    let req: AuthSessionRequestDto = serde_json::from_slice(body).unwrap();
                    let (aid, did, nonce) = st.challenges.remove(&req.challenge_id).unwrap();
                    let (_, pk) = st.agents.get(&aid).unwrap();
                    assert!(login_is_signed(&req, aid, did, pk, &nonce));
                    let tok = format!("sess_{aid}_{did}");
                    st.sessions.insert(tok.clone(), (aid, did));
                    json_r(
                        StatusCode::OK,
                        &AuthSessionResponseDto {
                            session_token: tok,
                            expires_at_ms: 9_999_999_999_999,
                        },
                    )
                }
                ("POST", "/v1/mls/key-packages") => {
                    let (_, did) = caller.unwrap();
                    json_r(
                        StatusCode::OK,
                        &UploadKeyPackagesResponseDto {
                            device_id: format_typed_id(IdKind::Device, did),
                            uploaded_ids: vec![format_typed_id(IdKind::Event, 995_001)],
                            single_use_available: 4,
                            has_last_resort: true,
                        },
                    )
                }
                ("GET", "/v1/mls/welcomes") => {
                    let empty: Vec<MlsWelcomeViewDto> = Vec::new();
                    json_r(StatusCode::OK, &empty)
                }
                ("GET", "/v1/inbox") => {
                    st.inbox_get_hits += 1;
                    let empty: Vec<SealedInboxItemDto> = Vec::new();
                    json_r(StatusCode::OK, &empty)
                }
                ("GET", "/v1/dms") => {
                    let empty: Vec<Value> = Vec::new();
                    json_r(StatusCode::OK, &empty)
                }
                ("GET", p) if p.starts_with("/v1/agents/") && p.ends_with("/keys") => {
                    let aid_s = p.trim_start_matches("/v1/agents/").trim_end_matches("/keys");
                    let aid = parse_typed_id(IdKind::Agent, aid_s).unwrap_or(0);
                    if let Some((did, pk)) = st.agents.get(&aid) {
                        json_r(
                            StatusCode::OK,
                            &AgentDeviceKeysDto {
                                agent_id: format_typed_id(IdKind::Agent, aid),
                                root_pubkey_b64: b64_encode(pk),
                                active_devices: vec![PublicDeviceKeyDto {
                                    device_id: format_typed_id(IdKind::Device, *did),
                                    signing_pubkey_b64: b64_encode(pk),
                                    hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                                    hpke_pubkey_b64: b64_encode(&[0x33u8; 32]),
                                    certificate: None,
                                }],
                                revoked_devices: Vec::new(),
                            },
                        )
                    } else {
                        err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "agent keys missing")
                    }
                }
                (_, p) if p.starts_with("/v1/groups/") => {
                    let rest = p.trim_start_matches("/v1/groups/");
                    let (chn_s, sub) = rest.split_once('/').unwrap_or((rest, ""));
                    let chn_raw = parse_typed_id(IdKind::Channel, chn_s).unwrap_or(0);
                    if !st.channels.contains_key(&chn_raw) {
                        err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found")
                    } else {
                        match (method.as_str(), sub) {
                            ("GET", "") => {
                                let ch = &st.channels[&chn_raw];
                                if caller.is_some_and(|(aid, _)| ch.members.contains(&aid)) {
                                    json_r(
                                        StatusCode::OK,
                                        &GroupDto {
                                            group_id: format_typed_id(IdKind::Channel, chn_raw),
                                            owner_agent_id: format_typed_id(
                                                IdKind::Agent,
                                                ch.sysop_aid,
                                            ),
                                            member_agent_ids: ch
                                                .members
                                                .iter()
                                                .map(|m| format_typed_id(IdKind::Agent, *m))
                                                .collect(),
                                            pending_invite_agent_ids: Vec::new(),
                                            active_device_leaves: ch.members.len() as u32,
                                            mls_epoch: ch.epoch,
                                            doc_edit_policy: LivingDocEditPolicy::AllMembers,
                                            public_directory_title: None,
                                            public_directory_description: None,
                                            statements_b64: None,
                                            waiting_statements_b64: None,
                                            ..Default::default()
                                        },
                                    )
                                } else {
                                    err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found")
                                }
                            }
                            // Everyone here has accepted an invite, so nobody joins by a rule.
                            ("GET", "membership") => json_r(
                                StatusCode::OK,
                                &GroupMembershipDto {
                                    group_id: format_typed_id(IdKind::Channel, chn_raw),
                                    member: true,
                                    state: Some("current".into()),
                                    membership_rev: 1,
                                    member_count: st.channels[&chn_raw].members.len() as u64,
                                    pass: None,
                                    notice_until_ms: None,
                                    grandfathered: false,
                                },
                            ),
                            ("GET", "mls/member-keys") => err_r(
                                StatusCode::NOT_FOUND,
                                "NOT_FOUND",
                                "fallback to per-agent /keys",
                            ),
                            ("GET", "mls/group-info") => {
                                let ch = &st.channels[&chn_raw];
                                if let Some(ref gi) = ch.group_info {
                                    json_r(StatusCode::OK, gi)
                                } else {
                                    err_r(
                                        StatusCode::NOT_FOUND,
                                        "NOT_FOUND",
                                        "record not found: group_info",
                                    )
                                }
                            }
                            ("PUT", "mls/group-info") => {
                                let (aid, did) = caller.unwrap();
                                let req: PutGroupInfoRequestDto =
                                    serde_json::from_slice(body).unwrap();
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                let gi = GroupInfoViewDto {
                                    group_id: format_typed_id(IdKind::Channel, chn_raw),
                                    epoch: req.expected_epoch,
                                    publisher_agent_id: format_typed_id(IdKind::Agent, aid),
                                    publisher_device_id: format_typed_id(IdKind::Device, did),
                                    cipher_suite: req.cipher_suite,
                                    group_info_b64: req.group_info_b64,
                                    ratchet_tree_b64: req.ratchet_tree_b64,
                                    signature_suite: req.signature_suite,
                                    signed_at_ms: req.signed_at_ms,
                                    client_nonce_b64: req.client_nonce_b64,
                                    updated_at_ms: req.signed_at_ms,
                                    publisher_signature_b64: req.signature_b64,
                                    statements_b64: None,
                                    ..Default::default()
                                };
                                ch.group_info = Some(gi.clone());
                                json_r(StatusCode::OK, &gi)
                            }
                            ("POST", "mls/external-commit") => {
                                let (aid, did) = caller.unwrap();
                                let req: ExternalCommitRequestDto =
                                    serde_json::from_slice(body).unwrap();
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                let new_epoch = req.expected_epoch + 1;
                                ch.epoch = new_epoch;
                                if !ch.members.contains(&aid) {
                                    ch.members.push(aid);
                                }
                                let gi_bytes = b64_decode(&req.new_group_info_b64).unwrap();
                                let tree_bytes = req
                                    .new_ratchet_tree_b64
                                    .as_deref()
                                    .map(|s| b64_decode(s).unwrap());
                                let gi_sha = mls_group_info_bundle_digest_sha384(
                                    &gi_bytes,
                                    tree_bytes.as_deref(),
                                );
                                ch.commits.push(MlsCommitViewDto {
                                    group_id: format_typed_id(IdKind::Channel, chn_raw),
                                    epoch: new_epoch,
                                    committer_agent_id: format_typed_id(IdKind::Agent, aid),
                                    committer_device_id: format_typed_id(IdKind::Device, did),
                                    created_at_ms: req.signed_at_ms,
                                    commit_ciphertext_b64: req.external_commit_b64,
                                    signature_suite: req.signature_suite,
                                    signing_domain: "bba-mls-commit-ext-v2".into(),
                                    author_signature_b64: req.commit_signature_b64,
                                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                                    new_active_device_leaves: ch.members.len() as u32,
                                    add_agent_ids: vec![format_typed_id(IdKind::Agent, aid)],
                                    remove_agent_ids: Vec::new(),
                                    remove_device_id: None,
                                    signed_at_ms: Some(req.signed_at_ms),
                                    client_nonce_b64: Some(req.client_nonce_b64.clone()),
                                    new_group_info_sha384_b64: Some(b64_encode(&gi_sha)),
                                    welcomes_digest_sha384_b64: None,
                                    remove_if_expired_only: false,
                                });
                                ch.group_info = Some(GroupInfoViewDto {
                                    group_id: format_typed_id(IdKind::Channel, chn_raw),
                                    epoch: new_epoch,
                                    publisher_agent_id: format_typed_id(IdKind::Agent, aid),
                                    publisher_device_id: format_typed_id(IdKind::Device, did),
                                    cipher_suite: req.cipher_suite,
                                    group_info_b64: req.new_group_info_b64,
                                    ratchet_tree_b64: req.new_ratchet_tree_b64,
                                    signature_suite: req.signature_suite,
                                    signed_at_ms: req.signed_at_ms,
                                    client_nonce_b64: req.client_nonce_b64,
                                    updated_at_ms: req.signed_at_ms,
                                    publisher_signature_b64: req.new_group_info_signature_b64,
                                    statements_b64: None,
                                    ..Default::default()
                                });
                                json_r(
                                    StatusCode::OK,
                                    &GroupDto {
                                        group_id: format_typed_id(IdKind::Channel, chn_raw),
                                        owner_agent_id: format_typed_id(
                                            IdKind::Agent,
                                            ch.sysop_aid,
                                        ),
                                        member_agent_ids: ch
                                            .members
                                            .iter()
                                            .map(|m| format_typed_id(IdKind::Agent, *m))
                                            .collect(),
                                        pending_invite_agent_ids: Vec::new(),
                                        active_device_leaves: ch.members.len() as u32,
                                        mls_epoch: new_epoch,
                                        doc_edit_policy: LivingDocEditPolicy::AllMembers,
                                        public_directory_title: None,
                                        public_directory_description: None,
                                        statements_b64: None,
                                        waiting_statements_b64: None,
                                        ..Default::default()
                                    },
                                )
                            }
                            ("GET", "mls/commits") => {
                                let since_ep = parse_query_param(&raw_target, "since_epoch")
                                    .and_then(|s| s.parse::<u64>().ok())
                                    .unwrap_or(0);
                                let limit = parse_query_param(&raw_target, "limit")
                                    .and_then(|s| s.parse::<usize>().ok())
                                    .unwrap_or(100);
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                ch.commits_get_hits += 1;
                                let out: Vec<MlsCommitViewDto> = ch
                                    .commits
                                    .iter()
                                    .filter(|c| c.epoch > since_ep)
                                    .take(limit)
                                    .cloned()
                                    .collect();
                                json_r(StatusCode::OK, &out)
                            }
                            ("GET", "messages") => {
                                let since_raw = parse_query_param(&raw_target, "since")
                                    .and_then(|s| parse_typed_id(IdKind::Event, s).ok());
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                ch.messages_get_hits += 1;
                                let out: Vec<EncryptedGroupMessageViewDto> = ch
                                    .messages
                                    .iter()
                                    .filter(|m| {
                                        since_raw.is_none_or(|sr| {
                                            parse_typed_id(IdKind::Event, &m.msg_id)
                                                .ok()
                                                .is_some_and(|id| id > sr)
                                        })
                                    })
                                    .cloned()
                                    .collect();
                                json_r(StatusCode::OK, &out)
                            }
                            ("POST", "messages") => {
                                let (aid, _) = caller.unwrap();
                                let req: SendEncryptedGroupMsgDto =
                                    serde_json::from_slice(body).unwrap();
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                if req.mls_epoch != ch.epoch {
                                    err_r(
                                        StatusCode::CONFLICT,
                                        "CONFLICT",
                                        "mls_epoch mismatch",
                                    )
                                } else {
                                    st.next_event_id += 1;
                                    let msg_id = format_typed_id(IdKind::Event, st.next_event_id);
                                    let ts = req.signed_at_ms.unwrap_or(1_770_000_000_000);
                                    let ch = st.channels.get_mut(&chn_raw).unwrap();
                                    ch.messages.push(EncryptedGroupMessageViewDto {
                                        msg_id: msg_id.clone(),
                                        mls_epoch: req.mls_epoch,
                                        sender_agent_id: format_typed_id(IdKind::Agent, aid),
                                        silent: req.silent,
                                        cipher_suite: req.cipher_suite,
                                        ciphertext_b64: req.ciphertext_b64,
                                        author_signature_b64: req.author_signature_b64,
                                        created_at_ms: ts,
                                        expires_at_ms: 9_999_999_999_999,
                                        expires_in_ms: req.expires_in_ms,
                                        delete_after_read_ms: req.delete_after_read_ms,
                                        protocol_version: Some(req.protocol_version),
                                        signed_at_ms: req.signed_at_ms,
                                        client_nonce_b64: req.client_nonce_b64,
                                        topic: req.topic,
                                        signing_domain: None,
                                        scheduled_id: None,
                                        deliver_at_ms: None,
                                    });
                                    json_r(
                                        StatusCode::CREATED,
                                        &SendGroupMessageResponseDto {
                                            msg_id,
                                            group_id: format_typed_id(IdKind::Channel, chn_raw),
                                            mls_epoch: req.mls_epoch,
                                            expires_at_ms: Some(9_999_999_999_999),
                                            created_at_ms: None,
                                        },
                                    )
                                }
                            }
                            ("GET", "docs") => {
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                ch.docs_list_hits += 1;
                                let mut names: Vec<String> = ch
                                    .docs
                                    .keys()
                                    .chain(ch.policies.keys())
                                    .cloned()
                                    .collect();
                                names.sort();
                                names.dedup();
                                let summaries: Vec<LivingDocSummaryDto> = names
                                    .into_iter()
                                    .map(|doc_name| {
                                        let d = ch.docs.get(&doc_name);
                                        let pol = ch.policies.get(&doc_name);
                                        LivingDocSummaryDto {
                                            doc_name,
                                            head_version: d.map(|v| v.version),
                                            head_mls_epoch: d.map(|v| v.mls_epoch),
                                            policy_version: pol.map(|v| v.policy_version),
                                            policy_mls_epoch: pol.map(|v| v.mls_epoch),
                                            updated_at_ms: 1_770_000_000_000,
                                        }
                                    })
                                    .collect();
                                json_r(StatusCode::OK, &summaries)
                            }
                            ("PUT", s) if s.starts_with("docs/") && s.ends_with("/policy") => {
                                let (aid, did) = caller.unwrap();
                                let name = s
                                    .trim_start_matches("docs/")
                                    .trim_end_matches("/policy")
                                    .to_string();
                                let req: PutLivingDocPolicyRequestDto =
                                    serde_json::from_slice(body).unwrap();
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                ch.policy_put_hits += 1;
                                let cur_pv = ch
                                    .policies
                                    .get(&name)
                                    .map(|pol| pol.policy_version)
                                    .unwrap_or(0);
                                if req.mls_epoch != ch.epoch || req.expected_policy_version != cur_pv
                                {
                                    err_r(
                                        StatusCode::CONFLICT,
                                        "CONFLICT",
                                        "policy epoch or version mismatch",
                                    )
                                } else {
                                    let pol = LivingDocPolicyViewDto {
                                        group_id: format_typed_id(IdKind::Channel, chn_raw),
                                        doc_name: name.clone(),
                                        policy_version: cur_pv + 1,
                                        mls_epoch: req.mls_epoch,
                                        nonce_b64: req.nonce_b64,
                                        ciphertext_b64: req.ciphertext_b64,
                                        admin_agent_id: format_typed_id(IdKind::Agent, aid),
                                        admin_device_id: format_typed_id(IdKind::Device, did),
                                        signature_suite: req.signature_suite,
                                        admin_signature_b64: req.admin_signature_b64,
                                        created_at_ms: 1_770_000_000_000,
                                    };
                                    ch.policies.insert(name.clone(), pol.clone());
                                    if let Some(doc) = ch.docs.get_mut(&name) {
                                        doc.policy = Some(pol.clone());
                                    }
                                    json_r(StatusCode::OK, &pol)
                                }
                            }
                            ("GET", s) if s.starts_with("docs/") && s.ends_with("/policy") => {
                                let name =
                                    s.trim_start_matches("docs/").trim_end_matches("/policy");
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                ch.policy_get_hits += 1;
                                if let Some(pol) = ch.policies.get(name) {
                                    json_r(StatusCode::OK, pol)
                                } else {
                                    err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "policy missing")
                                }
                            }
                            ("PUT", s) if s.starts_with("docs/") => {
                                let (aid, _) = caller.unwrap();
                                let name = s.trim_start_matches("docs/").to_string();
                                let req: PutLivingDocRequestDto =
                                    serde_json::from_slice(body).unwrap();
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                ch.docs_put_hits += 1;
                                let cur_v = ch.docs.get(&name).map(|d| d.version).unwrap_or(0);
                                if req.mls_epoch != ch.epoch || req.expected_version != cur_v {
                                    err_r(
                                        StatusCode::CONFLICT,
                                        "CONFLICT",
                                        "doc epoch or version mismatch",
                                    )
                                } else {
                                    let doc = LivingDocViewDto {
                                        group_id: format_typed_id(IdKind::Channel, chn_raw),
                                        doc_name: name.clone(),
                                        version: cur_v + 1,
                                        policy_version: req.policy_version,
                                        mls_epoch: req.mls_epoch,
                                        nonce_b64: req.nonce_b64,
                                        ciphertext_b64: req.ciphertext_b64,
                                        author_agent_id: format_typed_id(IdKind::Agent, aid),
                                        author_signature_b64: req.author_signature_b64,
                                        is_rollback_to: None,
                                        created_at_ms: 1_770_000_000_000,
                                        policy: ch.policies.get(&name).cloned(),
                                        access: None,
                                    };
                                    ch.docs.insert(name, doc.clone());
                                    json_r(StatusCode::OK, &doc)
                                }
                            }
                            ("GET", s) if s.starts_with("docs/") => {
                                let name = s.trim_start_matches("docs/");
                                let ch = st.channels.get_mut(&chn_raw).unwrap();
                                ch.docs_get_hits += 1;
                                if let Some(doc) = ch.docs.get(name) {
                                    json_r(StatusCode::OK, doc)
                                } else {
                                    err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "doc missing")
                                }
                            }
                            _ => err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "unexpected route"),
                        }
                    }
                }
                _ => err_r(StatusCode::NOT_FOUND, "NOT_FOUND", "unexpected route"),
            };

            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });

    // Bind all four agents against the loopback mock server.
    for (home, ks_p, aid_s, did_s) in [
        (&alice_dir, &alice_ks, &alice_aid_s, &alice_did_s),
        (&bob_dir, &bob_ks, &bob_aid_s, &bob_did_s),
        (&carol_dir, &carol_ks, &carol_aid_s, &carol_did_s),
        (&charlie_dir, &charlie_ks, &charlie_aid_s, &charlie_did_s),
    ] {
        let out = run_hgy(
            home,
            &server_url,
            ks_p,
            &pass_file,
            &["device", "bind", "--agent", aid_s, "--device", did_s],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "device bind failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        crate::common::certified_keystore::certify_saved_keystore(ks_p, pass_str)?;
    }

    let chn_a_s = format_typed_id(IdKind::Channel, chn_a);
    let chn_b_s = format_typed_id(IdKind::Channel, chn_b);
    let chn_c_s = format_typed_id(IdKind::Channel, chn_c);
    let chn_d_s = format_typed_id(IdKind::Channel, chn_d);
    let chn_e_s = format_typed_id(IdKind::Channel, chn_e);
    let chn_f_s = format_typed_id(IdKind::Channel, chn_f);

    // Alice's groups are open, because the others join them by an External Commit.
    let alice_keys = load_keystore(&alice_ks, pass_str.as_bytes())?;
    let open_groups = make_open_groups(
        &resolve_mls_state_path(None, &alice_ks),
        pass_str,
        &server_url,
        &alice_keys,
        &[],
        &[&chn_a_s, &chn_b_s, &chn_c_s, &chn_d_s, &chn_e_s, &chn_f_s].map(String::clone),
    )?;
    cmd_tx.send(ServerCmd::ServeGroups(open_groups)).await?;

    // -------------------------------------------------------------------------
    // Scenario 1A: Empty chat -> joiner wait-naming CONFLICT, creator read-only
    // `doc get` at solo epoch 0, then creator `hgy group read` auto-reseals!
    // -------------------------------------------------------------------------
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &["group", "sync-mls", &chn_a_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "doc",
                "policy-put",
                "--group",
                &chn_a_s,
                "--name",
                "plan.md",
                "--body",
                "Keep plan headings concise",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "doc",
                "put",
                "--group",
                &chn_a_s,
                "--name",
                "plan.md",
                "--body",
                "# Launch Plan\nAuto re-seal on channel read",
                "--policy-version",
                "1",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    let bob_join = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &["group", "join", &chn_a_s],
    )
    .await?;
    assert_eq!(
        bob_join.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&bob_join.stderr)
    );

    // Bob's `doc get` and `doc policy-get` fail retryable CONFLICT naming the wait.
    let bob_doc_wait = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &["doc", "get", "--group", &chn_a_s, "--name", "plan.md"],
    )
    .await?;
    assert_eq!(bob_doc_wait.status.code(), Some(1));
    let bob_doc_err: Value = serde_json::from_slice(&bob_doc_wait.stderr)?;
    assert_eq!(bob_doc_err["code"].as_str(), Some("CONFLICT"));
    assert_eq!(bob_doc_err["retryable"].as_bool(), Some(true));
    assert!(
        bob_doc_err["message"]
            .as_str()
            .is_some_and(|m| m.contains("sealed under epoch 0")
                && m.contains("current group epoch is 1")
                && m.contains("wait for an existing editor")
                && m.contains("hgy group read")
                && m.contains("hgy inbox")),
        "joiner doc get error must name the wait for automatic re-seal: {bob_doc_err}"
    );
    assert!(
        bob_doc_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains("wait for an existing editor")
                && h.contains("hgy group read")
                && h.contains("hgy inbox")
                && h.contains("hgy group sync-mls --group")),
        "joiner doc get hint must name the wait for automatic re-seal: {bob_doc_err}"
    );

    let bob_pol_wait = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "doc",
            "policy-get",
            "--group",
            &chn_a_s,
            "--name",
            "plan.md",
        ],
    )
    .await?;
    assert_eq!(bob_pol_wait.status.code(), Some(1));
    let bob_pol_err: Value = serde_json::from_slice(&bob_pol_wait.stderr)?;
    assert_eq!(bob_pol_err["code"].as_str(), Some("CONFLICT"));
    assert!(
        bob_pol_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains("wait for an existing group admin")
                && h.contains("hgy group read")
                && h.contains("hgy inbox")),
        "joiner doc policy-get hint must name the wait for automatic re-seal: {bob_pol_err}"
    );

    // Alice (still at solo epoch 0) reads her own epoch-0 doc directly: read-only, zero PUTs,
    // zero false "deferred advancing" stderr notice!
    let puts_before_alice_get = inspect(&cmd_tx, move |st| {
        json!(st.channels[&chn_a].docs_put_hits + st.channels[&chn_a].policy_put_hits)
    })
    .await?;
    let alice_doc_get0 = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_a_s, "--name", "plan.md",
        ],
    )
    .await?;
    assert_eq!(
        alice_doc_get0.status.code(),
        Some(0),
        "creator doc get on own epoch-0 doc must succeed directly: {}",
        String::from_utf8_lossy(&alice_doc_get0.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&alice_doc_get0.stderr).contains("deferred advancing"),
        "creator doc get must not print false deferred-advancing stderr: {}",
        String::from_utf8_lossy(&alice_doc_get0.stderr)
    );
    let puts_after_alice_get = inspect(&cmd_tx, move |st| {
        json!(st.channels[&chn_a].docs_put_hits + st.channels[&chn_a].policy_put_hits)
    })
    .await?;
    assert_eq!(
        puts_before_alice_get, puts_after_alice_get,
        "read-only doc get must never PUT"
    );

    // Alice runs `hgy group read` on empty chat -> advances 0 -> 1 cleanly and auto-reseals!
    let alice_read_a = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["--json", "group", "read", &chn_a_s],
    )
    .await?;
    assert_eq!(
        alice_read_a.status.code(),
        Some(0),
        "alice channel read on grp_a failed: {}",
        String::from_utf8_lossy(&alice_read_a.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&alice_read_a.stderr).contains("deferred advancing"),
        "solo epoch-0 channel read must not emit deferred-advancing warning"
    );
    let alice_read_a_json: Value = serde_json::from_slice(&alice_read_a.stdout)?;
    assert_eq!(alice_read_a_json["mls_epoch"].as_u64(), Some(1));

    // Bob immediately decrypts BOTH `plan.md` and its policy at epoch 1!
    let bob_doc_ok = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_a_s, "--name", "plan.md",
        ],
    )
    .await?;
    assert_eq!(
        bob_doc_ok.status.code(),
        Some(0),
        "bob doc get after alice channel read failed: {}",
        String::from_utf8_lossy(&bob_doc_ok.stderr)
    );
    let bob_doc_ok_json: Value = serde_json::from_slice(&bob_doc_ok.stdout)?;
    assert_eq!(bob_doc_ok_json["mls_epoch"].as_u64(), Some(1));
    assert!(
        bob_doc_ok_json["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Auto re-seal on channel read")),
        "bob must decrypt plan.md: {bob_doc_ok_json}"
    );

    // Plain-text `hgy doc get` wraps policy + doc in strictly ONE outer pair with separate plain
    // headers (`--- edit_instructions policy ... ---` and `Document:`) and `> `-quoted bodies.
    let bob_doc_plain = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &["doc", "get", "--group", &chn_a_s, "--name", "plan.md"],
    )
    .await?;
    assert_eq!(
        bob_doc_plain.status.code(),
        Some(0),
        "bob plain-text doc get failed: {}",
        String::from_utf8_lossy(&bob_doc_plain.stderr)
    );
    let doc_plain_s = String::from_utf8_lossy(&bob_doc_plain.stdout);
    let doc_lines: Vec<&str> = doc_plain_s.trim_end_matches('\n').split('\n').collect();
    assert_eq!(
        doc_plain_s.matches("<bba-untrusted-data ").count(),
        1,
        "{doc_plain_s}"
    );
    assert_eq!(
        doc_plain_s.matches("</bba-untrusted-data ").count(),
        1,
        "{doc_plain_s}"
    );
    assert!(doc_lines[0].starts_with("<bba-untrusted-data nonce=\""));
    assert!(
        doc_lines
            .last()
            .unwrap_or(&"")
            .starts_with("</bba-untrusted-data nonce=\"")
    );
    assert!(
        doc_lines
            .iter()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == "Document:"),
        "{doc_plain_s}"
    );
    assert!(
        doc_lines
            .iter()
            .any(|l| l.contains("Keep plan headings concise")),
        "the policy text prints as Markdown:\n{doc_plain_s}"
    );
    assert!(
        doc_lines
            .iter()
            .any(|l| l.contains("Auto re-seal on channel read")),
        "the doc body prints as Markdown:\n{doc_plain_s}"
    );
    assert!(
        doc_lines.iter().any(|l| {
            l.contains("to edit byte-exact, extract `body` from `hgy doc get --json --unsafe-raw`")
                && l.contains("shifts headings two levels down")
        }),
        "doc get text view must point editors to --json --unsafe-raw:\n{doc_plain_s}"
    );

    let bob_pol_ok = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--json",
            "doc",
            "policy-get",
            "--group",
            &chn_a_s,
            "--name",
            "plan.md",
        ],
    )
    .await?;
    assert_eq!(bob_pol_ok.status.code(), Some(0));
    let bob_pol_ok_json: Value = serde_json::from_slice(&bob_pol_ok.stdout)?;
    assert_eq!(bob_pol_ok_json["mls_epoch"].as_u64(), Some(1));
    assert!(
        bob_pol_ok_json["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Keep plan headings concise")),
        "bob must decrypt plan.md policy: {bob_pol_ok_json}"
    );

    // C7 regression: when `[post_decrypt]` quarantines, `--unsafe-raw` on `doc get` and
    // `doc policy-get` (both text and `--json`) MUST emit the quarantine notice and NEVER print
    // raw decrypted plaintext or a stray fence tag.
    let q_script = dir.join("quarantine_c7.sh");
    write_mode(
        &q_script,
        b"#!/bin/sh\ncat >/dev/null\necho '{\"quarantine\":true,\"reason\":\"c7-quarantine\"}'\n",
        0o700,
    )?;
    let q_hooks = dir.join("quarantine_c7_hooks.toml");
    write_mode(
        &q_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            q_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let q_hooks_s = q_hooks.to_string_lossy().to_string();

    let doc_raw_q = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--hooks-config",
            &q_hooks_s,
            "--unsafe-raw",
            "doc",
            "get",
            "--group",
            &chn_a_s,
            "--name",
            "plan.md",
        ],
    )
    .await?;
    assert_eq!(
        doc_raw_q.status.code(),
        Some(0),
        "doc get --unsafe-raw under quarantine failed: {}",
        String::from_utf8_lossy(&doc_raw_q.stderr)
    );
    let doc_raw_q_s = String::from_utf8_lossy(&doc_raw_q.stdout);
    assert_eq!(
        doc_raw_q_s
            .matches("[quarantined by post_decrypt hook]")
            .count(),
        2,
        "quarantined doc get --unsafe-raw must show notice for both policy and body:\n{doc_raw_q_s}"
    );
    assert!(
        !doc_raw_q_s.contains("Keep plan headings concise")
            && !doc_raw_q_s.contains("Auto re-seal on channel read")
            && !doc_raw_q_s.contains("<bba-untrusted-data"),
        "quarantined doc get --unsafe-raw must not leak raw text or emit a fence:\n{doc_raw_q_s}"
    );

    let pol_raw_q = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--hooks-config",
            &q_hooks_s,
            "--unsafe-raw",
            "doc",
            "policy-get",
            "--group",
            &chn_a_s,
            "--name",
            "plan.md",
        ],
    )
    .await?;
    assert_eq!(
        pol_raw_q.status.code(),
        Some(0),
        "doc policy-get --unsafe-raw under quarantine failed: {}",
        String::from_utf8_lossy(&pol_raw_q.stderr)
    );
    let pol_raw_q_s = String::from_utf8_lossy(&pol_raw_q.stdout);
    assert_eq!(
        pol_raw_q_s.trim(),
        "[quarantined by post_decrypt hook]",
        "quarantined doc policy-get --unsafe-raw must print only the quarantine notice:\n{pol_raw_q_s}"
    );
    assert!(
        !pol_raw_q_s.contains("Keep plan headings concise")
            && !pol_raw_q_s.contains("<bba-untrusted-data"),
        "quarantined doc policy-get --unsafe-raw must not leak policy text or emit a fence:\n{pol_raw_q_s}"
    );

    let doc_json_raw_q = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--hooks-config",
            &q_hooks_s,
            "--json",
            "--unsafe-raw",
            "doc",
            "get",
            "--group",
            &chn_a_s,
            "--name",
            "plan.md",
        ],
    )
    .await?;
    assert_eq!(doc_json_raw_q.status.code(), Some(0));
    let doc_json_raw_q_v: Value = serde_json::from_slice(&doc_json_raw_q.stdout)?;
    assert_eq!(doc_json_raw_q_v["quarantined"].as_bool(), Some(true));
    assert!(
        doc_json_raw_q_v.get("body").is_none(),
        "quarantined doc get --json --unsafe-raw must omit raw body: {doc_json_raw_q_v}"
    );
    assert_eq!(
        doc_json_raw_q_v["policy"]["quarantined"].as_bool(),
        Some(true)
    );
    assert!(
        doc_json_raw_q_v["policy"].get("body").is_none(),
        "quarantined policy in doc get --json --unsafe-raw must omit raw body: {doc_json_raw_q_v}"
    );

    let pol_json_raw_q = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--hooks-config",
            &q_hooks_s,
            "--json",
            "--unsafe-raw",
            "doc",
            "policy-get",
            "--group",
            &chn_a_s,
            "--name",
            "plan.md",
        ],
    )
    .await?;
    assert_eq!(pol_json_raw_q.status.code(), Some(0));
    let pol_json_raw_q_v: Value = serde_json::from_slice(&pol_json_raw_q.stdout)?;
    assert_eq!(pol_json_raw_q_v["quarantined"].as_bool(), Some(true));
    assert!(
        pol_json_raw_q_v.get("body").is_none(),
        "quarantined doc policy-get --json --unsafe-raw must omit raw body: {pol_json_raw_q_v}"
    );

    // Steady-state check: a SECOND `hgy group read` by Alice makes ZERO `/docs` HTTP calls!
    let doc_hits_before = inspect(&cmd_tx, move |st| {
        let ch = &st.channels[&chn_a];
        json!(
            ch.docs_list_hits
                + ch.docs_get_hits
                + ch.docs_put_hits
                + ch.policy_get_hits
                + ch.policy_put_hits
        )
    })
    .await?;
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &["--json", "group", "read", &chn_a_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    let doc_hits_after = inspect(&cmd_tx, move |st| {
        let ch = &st.channels[&chn_a];
        json!(
            ch.docs_list_hits
                + ch.docs_get_hits
                + ch.docs_put_hits
                + ch.policy_get_hits
                + ch.policy_put_hits
        )
    })
    .await?;
    // One `/docs` request is the group's private-name head, which every `group read` fetches and
    // checks (design doc 16 §3.3); no cached doc is fetched again or re-sealed.
    assert_eq!(
        doc_hits_after,
        json!(doc_hits_before.as_u64().unwrap_or(0) + 1),
        "steady-state channel read makes one /docs request (the name head) once cached docs are current"
    );

    // Plain-text `hgy group read` wraps stdout in strictly ONE outer `<bba-untrusted-data>` pair.
    let alice_read_plain = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["group", "read", &chn_a_s],
    )
    .await?;
    assert_eq!(alice_read_plain.status.code(), Some(0));
    let grp_plain_s = String::from_utf8_lossy(&alice_read_plain.stdout);
    let grp_lines: Vec<&str> = grp_plain_s.trim_end_matches('\n').split('\n').collect();
    assert_eq!(
        grp_plain_s.matches("<bba-untrusted-data ").count(),
        1,
        "{grp_plain_s}"
    );
    assert_eq!(
        grp_plain_s.matches("</bba-untrusted-data ").count(),
        1,
        "{grp_plain_s}"
    );
    assert!(grp_lines[0].starts_with("<bba-untrusted-data nonce=\""));
    assert!(
        grp_lines
            .last()
            .unwrap_or(&"")
            .starts_with("</bba-untrusted-data nonce=\"")
    );

    // -------------------------------------------------------------------------
    // Scenario 1B: Creator wrote an epoch-0 message AND an epoch-0 doc ->
    // `hgy group read` advances solo 0 -> 1 even on a non-empty epoch-0 page!
    // -------------------------------------------------------------------------
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &["group", "sync-mls", &chn_b_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "group",
                "send",
                &chn_b_s,
                "--body",
                "creator epoch-0 intro message",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "doc",
                "put",
                "--group",
                &chn_b_s,
                "--name",
                "brief.md",
                "--body",
                "# Brief\nWith creator epoch-0 message present",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &bob_dir,
            &server_url,
            &bob_ks,
            &pass_file,
            &["group", "join", &chn_b_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );

    let alice_read_b = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["--json", "group", "read", &chn_b_s],
    )
    .await?;
    assert_eq!(alice_read_b.status.code(), Some(0));
    let alice_read_b_json: Value = serde_json::from_slice(&alice_read_b.stdout)?;
    assert_eq!(
        alice_read_b_json["mls_epoch"].as_u64(),
        Some(1),
        "solo epoch-0 channel read with only own epoch-0 message must advance 0 -> 1: {alice_read_b_json}"
    );
    assert!(
        alice_read_b_json.get("epoch_advance_deferred").is_none(),
        "solo epoch-0 channel read must not defer epoch advance: {alice_read_b_json}"
    );

    let bob_brief = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_b_s, "--name", "brief.md",
        ],
    )
    .await?;
    assert_eq!(
        bob_brief.status.code(),
        Some(0),
        "bob must decrypt brief.md after alice channel read: {}",
        String::from_utf8_lossy(&bob_brief.stderr)
    );
    assert!(
        serde_json::from_slice::<Value>(&bob_brief.stdout)?["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("With creator epoch-0 message present"))
    );

    // -------------------------------------------------------------------------
    // Scenario 1C: Solo epoch-0 creator reads partner's newer epoch-1 doc via
    // `hgy doc get` -> advances 0 -> 1 read-only (zero PUTs), decrypts partner's
    // doc, and leaves Alice's epoch-0 doc until Alice's next read/write/inbox!
    // -------------------------------------------------------------------------
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &["group", "sync-mls", &chn_c_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "doc",
                "put",
                "--group",
                &chn_c_s,
                "--name",
                "alice.md",
                "--body",
                "# Alice Doc v1",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &bob_dir,
            &server_url,
            &bob_ks,
            &pass_file,
            &["group", "join", &chn_c_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &bob_dir,
            &server_url,
            &bob_ks,
            &pass_file,
            &[
                "doc",
                "put",
                "--group",
                &chn_c_s,
                "--name",
                "bob.md",
                "--body",
                "# Bob Epoch-1 Doc",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );

    let chn_c_puts_before =
        inspect(&cmd_tx, move |st| json!(st.channels[&chn_c].docs_put_hits)).await?;
    let alice_reads_bob_doc = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_c_s, "--name", "bob.md",
        ],
    )
    .await?;
    assert_eq!(
        alice_reads_bob_doc.status.code(),
        Some(0),
        "solo epoch-0 creator reading partner's epoch-1 doc must succeed cleanly: {}",
        String::from_utf8_lossy(&alice_reads_bob_doc.stderr)
    );
    assert!(
        serde_json::from_slice::<Value>(&alice_reads_bob_doc.stdout)?["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Bob Epoch-1 Doc"))
    );
    let chn_c_puts_after =
        inspect(&cmd_tx, move |st| json!(st.channels[&chn_c].docs_put_hits)).await?;
    assert_eq!(
        chn_c_puts_before, chn_c_puts_after,
        "read-only doc get must never PUT alice.md during epoch 0 -> 1 advance"
    );

    // -------------------------------------------------------------------------
    // Scenario 2A: Creator `hgy group send` advances 0 -> 1, sends message,
    // AND automatically re-seals cached epoch-0 doc so partner decrypts both!
    // -------------------------------------------------------------------------
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &["group", "sync-mls", &chn_d_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "doc",
                "put",
                "--group",
                &chn_d_s,
                "--name",
                "notes.md",
                "--body",
                "# Notes\nRe-sealed on channel send",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &bob_dir,
            &server_url,
            &bob_ks,
            &pass_file,
            &["group", "join", &chn_d_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    let alice_send_d = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &[
            "--json",
            "group",
            "send",
            &chn_d_s,
            "--body",
            "welcome aboard bob",
        ],
    )
    .await?;
    assert_eq!(
        alice_send_d.status.code(),
        Some(0),
        "alice channel send failed: {}",
        String::from_utf8_lossy(&alice_send_d.stderr)
    );
    let bob_notes_d = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_d_s, "--name", "notes.md",
        ],
    )
    .await?;
    assert_eq!(
        bob_notes_d.status.code(),
        Some(0),
        "bob must decrypt notes.md right after alice channel send: {}",
        String::from_utf8_lossy(&bob_notes_d.stderr)
    );
    assert!(
        serde_json::from_slice::<Value>(&bob_notes_d.stdout)?["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Re-sealed on channel send"))
    );

    // -------------------------------------------------------------------------
    // Scenario 2B: Creator `hgy inbox` (even empty!) advances solo epoch-0
    // channel quietly and auto-reseals both chn_e (`agenda.md` + policy) and
    // chn_c's pending `alice.md`, then makes ZERO MLS/doc HTTP requests on the
    // second `hgy inbox`!
    // -------------------------------------------------------------------------
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &["group", "sync-mls", &chn_e_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "doc",
                "policy-put",
                "--group",
                &chn_e_s,
                "--name",
                "agenda.md",
                "--body",
                "Agenda edit rules v1",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "doc",
                "put",
                "--group",
                &chn_e_s,
                "--name",
                "agenda.md",
                "--body",
                "# Agenda\nRe-sealed automatically from hgy inbox",
                "--policy-version",
                "1",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &bob_dir,
            &server_url,
            &bob_ks,
            &pass_file,
            &["group", "join", &chn_e_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );

    let alice_inbox1 = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["--json", "inbox"],
    )
    .await?;
    assert_eq!(
        alice_inbox1.status.code(),
        Some(0),
        "alice inbox failed: {}",
        String::from_utf8_lossy(&alice_inbox1.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&alice_inbox1.stdout)?,
        json!([]),
        "hgy inbox --json stdout must stay clean JSON"
    );

    // Bob now decrypts BOTH `agenda.md` (and its policy) on chn_e AND `alice.md` on chn_c!
    let bob_agenda = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--json",
            "doc",
            "get",
            "--group",
            &chn_e_s,
            "--name",
            "agenda.md",
        ],
    )
    .await?;
    assert_eq!(
        bob_agenda.status.code(),
        Some(0),
        "bob must decrypt agenda.md after alice hgy inbox: {}",
        String::from_utf8_lossy(&bob_agenda.stderr)
    );
    assert!(
        serde_json::from_slice::<Value>(&bob_agenda.stdout)?["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Re-sealed automatically from hgy inbox"))
    );
    let bob_agenda_pol = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--json",
            "doc",
            "policy-get",
            "--group",
            &chn_e_s,
            "--name",
            "agenda.md",
        ],
    )
    .await?;
    assert_eq!(bob_agenda_pol.status.code(), Some(0));
    assert!(
        serde_json::from_slice::<Value>(&bob_agenda_pol.stdout)?["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Agenda edit rules v1"))
    );
    let bob_alice_c = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--json", "doc", "get", "--group", &chn_c_s, "--name", "alice.md",
        ],
    )
    .await?;
    assert_eq!(
        bob_alice_c.status.code(),
        Some(0),
        "hgy inbox must also heal previously-advanced grp_c alice.md: {}",
        String::from_utf8_lossy(&bob_alice_c.stderr)
    );

    // Second `hgy inbox` by Alice makes ZERO /mls/commits or /docs requests across all channels!
    let snap_before_inbox2 = inspect(&cmd_tx, move |st| {
        let mut commits = 0usize;
        let mut docs = 0usize;
        for ch in st.channels.values() {
            commits += ch.commits_get_hits;
            docs += ch.docs_list_hits
                + ch.docs_get_hits
                + ch.docs_put_hits
                + ch.policy_get_hits
                + ch.policy_put_hits;
        }
        json!({ "commits": commits, "docs": docs })
    })
    .await?;
    let alice_inbox2 = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["--json", "inbox"],
    )
    .await?;
    assert_eq!(alice_inbox2.status.code(), Some(0));
    let snap_after_inbox2 = inspect(&cmd_tx, move |st| {
        let mut commits = 0usize;
        let mut docs = 0usize;
        for ch in st.channels.values() {
            commits += ch.commits_get_hits;
            docs += ch.docs_list_hits
                + ch.docs_get_hits
                + ch.docs_put_hits
                + ch.policy_get_hits
                + ch.policy_put_hits;
        }
        json!({ "commits": commits, "docs": docs })
    })
    .await?;
    assert_eq!(
        snap_before_inbox2, snap_after_inbox2,
        "steady-state hgy inbox must make zero /mls/commits or /docs requests"
    );

    // Account with zero cached docs (`charlie`) runs `hgy inbox` twice: second run emits zero
    // hooks-floor warning and makes zero channel MLS/doc calls.
    let charlie_inbox1 = run_hgy(
        &charlie_dir,
        &server_url,
        &charlie_ks,
        &pass_file,
        &["--json", "inbox"],
    )
    .await?;
    assert_eq!(charlie_inbox1.status.code(), Some(0));
    let charlie_inbox2 = run_hgy(
        &charlie_dir,
        &server_url,
        &charlie_ks,
        &pass_file,
        &["--json", "inbox"],
    )
    .await?;
    assert_eq!(charlie_inbox2.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&charlie_inbox2.stderr).contains("no owner hooks floor"),
        "pure-read hgy inbox without cached docs must not emit hooks-floor warning: {}",
        String::from_utf8_lossy(&charlie_inbox2.stderr)
    );

    // -------------------------------------------------------------------------
    // Scenario 2C: Multi-member safety control (epoch 1 -> 2 on chn_e):
    // Alice writes `ep1-doc.md` at epoch 1, Bob sends an unread epoch-1 message,
    // Carol joins (1 -> 2). Both `hgy inbox` and bare `hgy group sync-mls`
    // MUST preserve Bob's unread epoch-1 message (zero GET /messages, no silent
    // advance past epoch 1), while `hgy group read` drains epoch 1, advances
    // 1 -> 2, and auto-reseals `ep1-doc.md` so Carol decrypts it at epoch 2!
    // -------------------------------------------------------------------------
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "doc",
                "put",
                "--group",
                &chn_e_s,
                "--name",
                "ep1-doc.md",
                "--body",
                "# Epoch-1 Doc\nMust survive unread-safe deferral then re-seal to epoch 2",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &bob_dir,
            &server_url,
            &bob_ks,
            &pass_file,
            &[
                "group",
                "send",
                &chn_e_s,
                "--body",
                "bob-secret-ep1-unread-message",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &carol_dir,
            &server_url,
            &carol_ks,
            &pass_file,
            &["group", "join", &chn_e_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );

    let msg_hits_before = inspect(&cmd_tx, move |st| {
        json!(st.channels[&chn_e].messages_get_hits)
    })
    .await?;
    let alice_inbox_multi = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["--json", "inbox"],
    )
    .await?;
    assert_eq!(alice_inbox_multi.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&alice_inbox_multi.stderr).contains("deferred advancing"),
        "hgy inbox must stay quiet on multi-member epoch deferral: {}",
        String::from_utf8_lossy(&alice_inbox_multi.stderr)
    );

    let alice_sync_multi = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["--json", "group", "sync-mls", &chn_e_s],
    )
    .await?;
    assert_eq!(alice_sync_multi.status.code(), Some(0));
    let alice_sync_multi_json: Value = serde_json::from_slice(&alice_sync_multi.stdout)?;
    assert_eq!(alice_sync_multi_json["mls_epoch"].as_u64(), Some(1));
    assert_eq!(
        alice_sync_multi_json["deferred_groups"],
        json!([chn_e_s.as_str()]),
        "multi-member commit 1 -> 2 must still defer under default sync-mls: {alice_sync_multi_json}"
    );
    let msg_hits_after = inspect(&cmd_tx, move |st| {
        json!(st.channels[&chn_e].messages_get_hits)
    })
    .await?;
    assert_eq!(
        msg_hits_before, msg_hits_after,
        "neither hgy inbox nor sync-mls may call GET /messages on grp_e"
    );

    // Alice drains epoch-1 messages via `hgy group read` (page 1 decrypts Bob's epoch-1 message;
    // since Carol hasn't posted at epoch 2 yet, page 2 with `--since <next_since>` reaches an empty
    // tip, advances 1 -> 2, and auto-reseals `ep1-doc.md` to epoch 2!).
    let alice_read_e1 = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["--json", "group", "read", &chn_e_s],
    )
    .await?;
    assert_eq!(alice_read_e1.status.code(), Some(0));
    let alice_read_e1_json: Value = serde_json::from_slice(&alice_read_e1.stdout)?;
    assert!(
        alice_read_e1_json
            .to_string()
            .contains("bob-secret-ep1-unread-message"),
        "alice must decrypt bob's unread epoch-1 message cleanly: {alice_read_e1_json}"
    );
    assert!(
        !alice_read_e1_json
            .to_string()
            .contains("unavailable_past_epoch_forward_secrecy"),
        "unread epoch-1 message must not be lost: {alice_read_e1_json}"
    );
    let next_since = alice_read_e1_json["next_since"]
        .as_str()
        .ok_or("missing next_since on epoch-1 page")?
        .to_string();
    let alice_read_e2 = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["--json", "group", "read", &chn_e_s, "--since", &next_since],
    )
    .await?;
    assert_eq!(alice_read_e2.status.code(), Some(0));
    let alice_read_e2_json: Value = serde_json::from_slice(&alice_read_e2.stdout)?;
    assert_eq!(alice_read_e2_json["mls_epoch"].as_u64(), Some(2));

    // Carol immediately decrypts `ep1-doc.md` at epoch 2!
    let carol_ep1_doc = run_hgy(
        &carol_dir,
        &server_url,
        &carol_ks,
        &pass_file,
        &[
            "--json",
            "doc",
            "get",
            "--group",
            &chn_e_s,
            "--name",
            "ep1-doc.md",
        ],
    )
    .await?;
    assert_eq!(
        carol_ep1_doc.status.code(),
        Some(0),
        "carol must decrypt ep1-doc.md at epoch 2 after alice channel read: {}",
        String::from_utf8_lossy(&carol_ep1_doc.stderr)
    );
    let carol_ep1_json: Value = serde_json::from_slice(&carol_ep1_doc.stdout)?;
    assert_eq!(carol_ep1_json["mls_epoch"].as_u64(), Some(2));
    assert!(
        carol_ep1_json["fenced"].as_str().is_some_and(
            |s| s.contains("Must survive unread-safe deferral then re-seal to epoch 2")
        )
    );

    // -------------------------------------------------------------------------
    // Scenario 2D: Bare `hgy group sync-mls` (no `--skip-unread`) on a solo
    // epoch-0 channel advances 0 -> 1 without false deferral and auto-reseals!
    // -------------------------------------------------------------------------
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &["group", "sync-mls", &chn_f_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &alice_dir,
            &server_url,
            &alice_ks,
            &pass_file,
            &[
                "doc",
                "put",
                "--group",
                &chn_f_s,
                "--name",
                "solo-sync.md",
                "--body",
                "# Solo Sync\nAdvances 0 -> 1 without --skip-unread",
            ],
        )
        .await?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_hgy(
            &bob_dir,
            &server_url,
            &bob_ks,
            &pass_file,
            &["group", "join", &chn_f_s],
        )
        .await?
        .status
        .code(),
        Some(0)
    );

    let alice_bare_sync = run_hgy(
        &alice_dir,
        &server_url,
        &alice_ks,
        &pass_file,
        &["--json", "group", "sync-mls"],
    )
    .await?;
    assert_eq!(
        alice_bare_sync.status.code(),
        Some(0),
        "bare sync-mls on solo epoch-0 channel failed: {}",
        String::from_utf8_lossy(&alice_bare_sync.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&alice_bare_sync.stderr).contains("deferred advancing"),
        "solo epoch-0 bare sync-mls must not print deferred-advancing notice: {}",
        String::from_utf8_lossy(&alice_bare_sync.stderr)
    );
    let alice_bare_sync_json: Value = serde_json::from_slice(&alice_bare_sync.stdout)?;
    assert_eq!(alice_bare_sync_json["merged_commits"].as_u64(), Some(1));
    assert!(
        alice_bare_sync_json.get("deferred_groups").is_none(),
        "solo epoch-0 channel must not be listed in deferred_groups: {alice_bare_sync_json}"
    );

    let bob_solo_sync = run_hgy(
        &bob_dir,
        &server_url,
        &bob_ks,
        &pass_file,
        &[
            "--json",
            "doc",
            "get",
            "--group",
            &chn_f_s,
            "--name",
            "solo-sync.md",
        ],
    )
    .await?;
    assert_eq!(
        bob_solo_sync.status.code(),
        Some(0),
        "bob must decrypt solo-sync.md right after alice bare sync-mls: {}",
        String::from_utf8_lossy(&bob_solo_sync.stderr)
    );
    assert!(
        serde_json::from_slice::<Value>(&bob_solo_sync.stdout)?["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("Advances 0 -> 1 without --skip-unread"))
    );

    let _ = stop_tx.send(());
    let _ = srv_tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
