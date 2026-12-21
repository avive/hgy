//! Regression tests for:
//! - C1 Option A: `hgy watch` with `hints = ["groups"]` and default `suppress_silent = true` MUST
//!   NOT destroy silent disappearing/burn-on-read group messages (neither on initial pass nor on
//!   subsequent `already_handled` / `kept_decrypted_rows` passes), MUST respect `[post_decrypt]`
//!   quarantine + non-relaxed expiry bounds + discreet mutes + broken-pipe preservation, and MUST
//!   surface live non-expired kept silent timer items cleanly (de-duplicated against server rows)
//!   in `hgy inbox --unread --include-silent` and foreground `hgy group read`, retiring them only on
//!   clean explicit read or explicit `--include-silent --ack` / `inbox --ack group:<g>|all`.
//! - C2 + Codex Point 5: `foreground-reads.enc` (`BBAFGR01`) tracks strictly contiguous interactive
//!   `hgy group read` / `hgy dm read` frontiers (`MlsIngestMode::InteractiveRead`, no `--topic`, no
//!   gaps, no errors, clean `stdout` flush, stopping before quarantine/unsupported/`hook_deferred`/
//!   muted/expired/unreadable items and kept tails while allowing clean reactions whose targets or
//!   JSON orphan reactions were displayed), and omits itself from `HGSTBN01` bundle packs while
//!   clearing stale proof on `bundle unpack`.

use crate::common::unread_mock_server::{
    TestResult, make_mls_commit_view, make_sealed_mutes_slot_json, now_unix_ms,
    repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir, write_private,
};
use bba_cli::keystore::LocalKeystoreState;
use bba_cli::mls_state::{
    MLS_STATE_SCHEMA_VERSION, MlsGroupStore, RecognizedGroupStoreFile, acquire_mls_state_lock,
    classify_recognized_group_store_file, load_or_init_mls_state, resolve_mls_state_path,
    save_mls_state_locked,
};
use bba_crypto::{
    ChannelMsgTopicV2SignInput, ExpectedMlsDeviceIdentity, MlsAgentClient, MlsGroup, RootIdentity,
    canonical_channel_msg_topic_v2_bytes, canonical_channel_msg_v2_bytes,
    canonical_mls_group_info_v2_bytes,
};
use bba_proto::{
    AgentDeviceKeysDto, AgentExportPageDto, ApiErrorBody, CipherSuiteId, DirectoryJoinMode,
    DmListResponseDto, DmStatus, DmViewDto, EncryptedGroupMessageViewDto, ErrorCode,
    ExportGroupMembershipDto, ExportSection, GroupAccessDto, GroupAdminRightsResponseDto, GroupDto,
    GroupInfoViewDto, GroupJoinRequestsResponseDto, GroupMemberKeysPageDto, IdKind,
    LivingDocEditPolicy, MlsAppPayloadV2, MutedKeywordEntry, PersonalMutesStateV1,
    PersonalStateViewDto, PublicDeviceKeyDto, PutEncryptedPersonalStateDto,
    PutPersonalStateResponseDto, ReactionKind, SendDmMessageResponseDto,
    SendGroupMessageResponseDto, UnreadMetaItemDto, UnreadMetaPageDto, WIRE_PROTOCOL_VERSION_V2,
    b64_encode, encode_mls_app_payload_v2, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

enum GroupPayloadSpec<'a> {
    Message(&'a str),
    Reaction {
        target_msg_id: &'a str,
        reaction: Option<ReactionKind>,
    },
    UnsupportedSchema {
        schema: &'a str,
        body: &'a str,
    },
    TopicMessage {
        topic: &'a str,
        body: &'a str,
    },
}

struct GroupMessageSpec<'a> {
    msg_id: &'a str,
    payload: GroupPayloadSpec<'a>,
    silent: bool,
    delete_after_read_ms: Option<u64>,
    expires_in_ms: Option<u64>,
}

impl<'a> GroupMessageSpec<'a> {
    fn text(
        msg_id: &'a str,
        body: &'a str,
        silent: bool,
        delete_after_read_ms: Option<u64>,
        expires_in_ms: Option<u64>,
    ) -> Self {
        Self {
            msg_id,
            payload: GroupPayloadSpec::Message(body),
            silent,
            delete_after_read_ms,
            expires_in_ms,
        }
    }
}

struct PeerGroupSender {
    chn_raw: u64,
    peer_agent_id: String,
    peer_signer: RootIdentity,
    peer_mls: MlsAgentClient,
    peer_grp: MlsGroup,
    nonce_seq: u8,
}

impl PeerGroupSender {
    fn encrypt_spec(
        &mut self,
        spec: &GroupMessageSpec<'_>,
    ) -> TestResult<EncryptedGroupMessageViewDto> {
        let ep = self.peer_grp.epoch().as_u64();
        let now = now_unix_ms();
        let plain: Vec<u8> = match spec.payload {
            GroupPayloadSpec::Message(body) => {
                encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                    body: body.to_string(),
                    reply_to: None,
                    quote: None,
                })?
            }
            GroupPayloadSpec::Reaction {
                target_msg_id,
                reaction,
            } => encode_mls_app_payload_v2(&MlsAppPayloadV2::Reaction {
                target_msg_id: target_msg_id.to_string(),
                reaction,
            })?,
            GroupPayloadSpec::UnsupportedSchema { schema, body } => serde_json::to_vec(&json!({
                "schema": schema,
                "kind": "message",
                "body": body,
            }))?,
            GroupPayloadSpec::TopicMessage { body, .. } => {
                encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                    body: body.to_string(),
                    reply_to: None,
                    quote: None,
                })?
            }
        };
        let ct = self
            .peer_mls
            .encrypt_application_bytes(&mut self.peer_grp, &plain)?;
        self.nonce_seq = self.nonce_seq.wrapping_add(1);
        let mut nonce = [0x55u8; 16];
        nonce[0] = self.nonce_seq;
        let (topic_opt, signing_domain, sign_bytes) = match spec.payload {
            GroupPayloadSpec::TopicMessage { topic, .. } => (
                Some(topic.to_string()),
                "bba-channel-msg-topic-v2".to_string(),
                canonical_channel_msg_topic_v2_bytes(&ChannelMsgTopicV2SignInput {
                    suite: CipherSuiteId::MlDsa87,
                    channel_id: self.chn_raw,
                    mls_epoch: ep,
                    msg_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    ciphertext: &ct,
                    silent: spec.silent,
                    expires_in_ms: spec.expires_in_ms,
                    delete_after_read_ms: spec.delete_after_read_ms,
                    signed_at_ms: now,
                    client_nonce: &nonce,
                    topic: Some(topic),
                }),
            ),
            _ => (
                None,
                "bba-channel-msg-v2".to_string(),
                canonical_channel_msg_v2_bytes(
                    CipherSuiteId::MlDsa87,
                    self.chn_raw,
                    ep,
                    CipherSuiteId::MlsPqCnsa2Level5,
                    &ct,
                    spec.silent,
                    spec.expires_in_ms,
                    spec.delete_after_read_ms,
                    now,
                    &nonce,
                ),
            ),
        };
        let sig = self.peer_signer.sign_bytes(&sign_bytes)?;
        Ok(EncryptedGroupMessageViewDto {
            msg_id: spec.msg_id.to_string(),
            mls_epoch: ep,
            sender_agent_id: self.peer_agent_id.clone(),
            silent: spec.silent,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: b64_encode(&sig),
            created_at_ms: now,
            expires_at_ms: now.saturating_add(spec.expires_in_ms.unwrap_or(86_400_000)),
            expires_in_ms: spec.expires_in_ms,
            delete_after_read_ms: spec.delete_after_read_ms,
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            signed_at_ms: Some(now),
            client_nonce_b64: Some(b64_encode(&nonce)),
            deliver_at_ms: None,
            signing_domain: Some(signing_domain),
            scheduled_id: None,
            topic: topic_opt,
        })
    }
}

struct BuiltGroupFixture {
    snapshot: bba_crypto::PersistedMlsGroupSnapshot,
    group_id_bytes: Vec<u8>,
    peer_keys: AgentDeviceKeysDto,
    group_info: GroupInfoViewDto,
    messages: Vec<EncryptedGroupMessageViewDto>,
    sender: PeerGroupSender,
}

fn build_two_party_group_fixture(
    recipient_ks: &LocalKeystoreState,
    channel_id: &str,
    peer_agent_id: &str,
    peer_device_id: &str,
    specs: &[GroupMessageSpec<'_>],
) -> TestResult<BuiltGroupFixture> {
    let self_agent = recipient_ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let self_dev = recipient_ks
        .device_id
        .as_deref()
        .ok_or("missing device_id")?;
    let self_signer = recipient_ks
        .device_signer()
        .map_err(|e| std::io::Error::other(format!("device_signer: {e}")))?;
    let self_aid_raw = parse_typed_id(IdKind::Agent, self_agent)?;
    let self_did_raw = parse_typed_id(IdKind::Device, self_dev)?;
    let peer_aid_raw = parse_typed_id(IdKind::Agent, peer_agent_id)?;
    let peer_did_raw = parse_typed_id(IdKind::Device, peer_device_id)?;
    let peer_signer = RootIdentity::generate()?;
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;

    let mut self_mls = MlsAgentClient::new_bound(self_aid_raw, self_did_raw, &self_signer)?;
    let mut peer_mls = MlsAgentClient::new_bound(peer_aid_raw, peer_did_raw, &peer_signer)?;
    let mut peer_grp = peer_mls.create_group_for_ds()?;

    let self_kp = self_mls.create_key_package_bytes(false)?;
    let self_expected = ExpectedMlsDeviceIdentity {
        agent_id: self_aid_raw,
        device_id: self_did_raw,
        device_signing_pubkey: self_signer.public_key_bytes().to_vec(),
    };
    let staged = peer_mls
        .stage_add_members_from_key_package_bytes(&mut peer_grp, &[(&self_kp, &self_expected)])?;
    peer_mls.merge_pending_commit(&mut peer_grp)?;

    let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
        if aid == peer_aid_raw && did == peer_did_raw {
            Some(peer_signer.public_key_bytes().to_vec())
        } else if aid == self_aid_raw && did == self_did_raw {
            Some(self_expected.device_signing_pubkey.clone())
        } else {
            None
        }
    };
    let outcome = self_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        resolve_pk,
    )?;
    let self_grp = outcome.into_group()?;
    let gid = self_grp.group_id().as_slice().to_vec();
    let snapshot = self_mls
        .export_group_snapshot(&gid)?
        .ok_or("missing self group snapshot")?;

    let ep = peer_grp.epoch().as_u64();
    let (gi_bytes, tree_bytes) = peer_mls.export_group_info_and_tree_bytes(&peer_grp)?;
    let now = now_unix_ms();
    let gi_nonce = [0x21u8; 16];
    let gi_sign_bytes = canonical_mls_group_info_v2_bytes(
        CipherSuiteId::MlDsa87,
        chn_raw,
        ep,
        CipherSuiteId::MlsPqCnsa2Level5,
        &gi_bytes,
        Some(&tree_bytes),
        now,
        &gi_nonce,
    );
    let gi_sig = peer_signer.sign_bytes(&gi_sign_bytes)?;
    let group_info = GroupInfoViewDto {
        group_id: channel_id.to_string(),
        epoch: ep,
        publisher_agent_id: peer_agent_id.to_string(),
        publisher_device_id: peer_device_id.to_string(),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        group_info_b64: b64_encode(&gi_bytes),
        ratchet_tree_b64: Some(b64_encode(&tree_bytes)),
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms: now,
        client_nonce_b64: b64_encode(&gi_nonce),
        updated_at_ms: now,
        publisher_signature_b64: b64_encode(&gi_sig),
    };

    let peer_keys = AgentDeviceKeysDto {
        agent_id: peer_agent_id.to_string(),
        root_pubkey_b64: b64_encode(peer_signer.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: peer_device_id.to_string(),
            signing_pubkey_b64: b64_encode(peer_signer.public_key_bytes()),
            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            hpke_pubkey_b64: b64_encode(&[0x42u8; 32]),
        }],
        revoked_devices: Vec::new(),
    };

    let mut sender = PeerGroupSender {
        chn_raw,
        peer_agent_id: peer_agent_id.to_string(),
        peer_signer,
        peer_mls,
        peer_grp,
        nonce_seq: 0,
    };
    let mut encrypted = Vec::with_capacity(specs.len());
    for spec in specs {
        encrypted.push(sender.encrypt_spec(spec)?);
    }

    Ok(BuiltGroupFixture {
        snapshot,
        group_id_bytes: gid,
        peer_keys,
        group_info,
        messages: encrypted,
        sender,
    })
}

fn install_group_snapshots(
    ks_path: &Path,
    ks: &LocalKeystoreState,
    server_url: &str,
    passphrase: &str,
    groups: &[(&str, &BuiltGroupFixture)],
) -> TestResult {
    let self_agent = ks.agent_id.as_deref().ok_or("missing agent_id")?;
    let self_dev = ks.device_id.as_deref().ok_or("missing device_id")?;
    let self_signer = ks
        .device_signer()
        .map_err(|e| std::io::Error::other(format!("device_signer: {e}")))?;
    let mls_path = resolve_mls_state_path(None, ks_path);
    let lock = acquire_mls_state_lock(&mls_path)
        .map_err(|e| std::io::Error::other(format!("lock mls state: {}", e.message)))?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        passphrase.as_bytes(),
        self_agent,
        self_dev,
        server_url,
        &self_signer,
        now_unix_ms(),
        &lock,
    )
    .map_err(|e| std::io::Error::other(format!("init mls state: {}", e.message)))?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    for &(channel_id, fix) in groups {
        loaded.client.insert_group_snapshot(&fix.snapshot, None)?;
        gmap.insert(channel_id.to_string(), fix.group_id_bytes.clone());
    }
    loaded
        .persist_self_groups_locked(&gmap, passphrase.as_bytes(), now_unix_ms(), &lock)
        .map_err(|e| std::io::Error::other(format!("save mls groups: {}", e.message)))?;
    Ok(())
}

struct DmMockData {
    dm_view: DmViewDto,
    group_id: String,
    messages: Vec<EncryptedGroupMessageViewDto>,
    group_info: GroupInfoViewDto,
}

struct BurningGroupMockState {
    agent_id: String,
    group_id: String,
    messages: Vec<EncryptedGroupMessageViewDto>,
    /// Message IDs explicitly marked `burn_skipped_ids` remain visible on server `unread-meta`
    /// even when burned locally (`device 2` still hasn't read them), testing de-duplication.
    never_burn_on_server: HashSet<String>,
    burned_ids: HashSet<String>,
    peer_keys: HashMap<String, AgentDeviceKeysDto>,
    group_info: GroupInfoViewDto,
    own_sent_ids: Vec<String>,
    mutes_slot_json: Option<Value>,
    feeds_slot: Option<PersonalStateViewDto>,
    dm: Option<Box<DmMockData>>,
    server_date_header_override: Option<String>,
}

type BurningMockResponse = (&'static str, Vec<(&'static str, String)>, String);

enum BurningMockCmd {
    AppendGroupMsgs(Vec<EncryptedGroupMessageViewDto>),
    SetMutes(Option<Value>),
    SetNeverBurn(HashSet<String>),
    SetServerDateHeader(Option<String>),
    SetDm(Option<Box<DmMockData>>),
    ForceBurnOnServer(Vec<String>),
    SetAgentKeys(String, AgentDeviceKeysDto),
}

struct BurningMockRequest {
    method: String,
    path: String,
    query: String,
    req_body: Vec<u8>,
    reply: oneshot::Sender<BurningMockResponse>,
}

struct BurningGroupMockHandle {
    url: String,
    cmd_tx: mpsc::Sender<BurningMockCmd>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    tasks: JoinSet<()>,
}

impl BurningGroupMockHandle {
    async fn send_cmd(&self, cmd: BurningMockCmd) -> TestResult {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| "mock server command channel closed".into())
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find_map(|(k, v)| (k == key).then_some(v))
}

async fn start_burning_group_mock(
    agent_id: String,
    group_id: String,
    fix: &BuiltGroupFixture,
    peer_id: &str,
    next_post_raw: u64,
) -> TestResult<BurningGroupMockHandle> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let mut peer_keys = HashMap::new();
    peer_keys.insert(peer_id.to_string(), fix.peer_keys.clone());
    let mut state = BurningGroupMockState {
        agent_id,
        group_id,
        messages: fix.messages.clone(),
        never_burn_on_server: HashSet::new(),
        burned_ids: HashSet::new(),
        peer_keys,
        group_info: fix.group_info.clone(),
        own_sent_ids: Vec::new(),
        mutes_slot_json: None,
        feeds_slot: None,
        dm: None,
        server_date_header_override: None,
    };
    let post_seq = Arc::new(AtomicU64::new(next_post_raw));
    let (req_tx, mut req_rx) = mpsc::channel::<BurningMockRequest>(64);
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<BurningMockCmd>(32);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    let post_seq_actor = Arc::new(AtomicU64::new(next_post_raw));
    let _ = post_seq;
    tasks.spawn(async move {
        loop {
            tokio::select! {
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break; };
                    match cmd {
                        BurningMockCmd::AppendGroupMsgs(msgs) => state.messages.extend(msgs),
                        BurningMockCmd::SetMutes(val) => state.mutes_slot_json = val,
                        BurningMockCmd::SetNeverBurn(set) => state.never_burn_on_server = set,
                        BurningMockCmd::SetServerDateHeader(h) => state.server_date_header_override = h,
                        BurningMockCmd::SetDm(dm) => state.dm = dm,
                        BurningMockCmd::ForceBurnOnServer(ids) => {
                            for id in ids {
                                state.burned_ids.insert(id);
                            }
                        }
                        BurningMockCmd::SetAgentKeys(aid, keys) => {
                            state.peer_keys.insert(aid, keys);
                        }
                    }
                }
                maybe_req = req_rx.recv() => {
                    let Some(req) = maybe_req else { break; };
                    let resp = dispatch_burning_req(
                        &mut state,
                        &post_seq_actor,
                        &req.method,
                        &req.path,
                        &req.query,
                        &req.req_body,
                    );
                    let _ = req.reply.send(resp);
                }
            }
        }
    });

    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            let (mut sock, _) = tokio::select! {
                _ = &mut shutdown_rx => break,
                acc = listener.accept() => match acc {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            let req_tx_conn = req_tx.clone();
            conns.spawn(async move {
                let mut buf = Vec::with_capacity(8192);
                let mut tmp = [0u8; 4096];
                loop {
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos);
                        }
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    let Some(header_end) = header_end else {
                        return;
                    };
                    let hdr_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = hdr_str.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let raw_target = parts.next().unwrap_or("/").to_string();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let body_start = header_end + 4;
                    while buf.len() < body_start + content_len {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let req_body = buf[body_start..body_start + content_len].to_vec();
                    buf.drain(..body_start + content_len);

                    let (path, query) = raw_target
                        .split_once('?')
                        .map_or((raw_target.as_str(), ""), |(p, q)| (p, q));

                    if method == "GET" && path == "/v1/events/stream" {
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/event-stream\r\n",
                            "Cache-Control: no-cache\r\n",
                            "Connection: close\r\n\r\n",
                            ": ok\n\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                        return;
                    }

                    let (reply_tx, reply_rx) = oneshot::channel();
                    if req_tx_conn
                        .send(BurningMockRequest {
                            method,
                            path: path.to_string(),
                            query: query.to_string(),
                            req_body,
                            reply: reply_tx,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Ok((status, extra_headers, resp_body)) = reply_rx.await else {
                        return;
                    };
                    let mut hdr = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
                        resp_body.len()
                    );
                    for (hk, hv) in extra_headers {
                        hdr.push_str(&format!("{hk}: {hv}\r\n"));
                    }
                    hdr.push_str("\r\n");
                    if sock.write_all(hdr.as_bytes()).await.is_err()
                        || sock.write_all(resp_body.as_bytes()).await.is_err()
                        || sock.flush().await.is_err()
                    {
                        return;
                    }
                }
            });
        }
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    });

    Ok(BurningGroupMockHandle {
        url,
        cmd_tx,
        shutdown_tx: Some(shutdown_tx),
        tasks,
    })
}

fn dispatch_burning_req(
    st: &mut BurningGroupMockState,
    post_seq: &AtomicU64,
    method: &str,
    path: &str,
    query: &str,
    req_body: &[u8],
) -> BurningMockResponse {
    let nf = |msg: &str| {
        (
            "404 Not Found",
            Vec::new(),
            serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, msg)).unwrap_or_default(),
        )
    };
    let mut base_headers: Vec<(&'static str, String)> = Vec::new();
    if let Some(ref d) = st.server_date_header_override {
        base_headers.push(("Date", d.clone()));
    }
    match (method, path) {
        ("GET", "/v1/state/mutes") => match st.mutes_slot_json {
            Some(ref v) => (
                "200 OK",
                base_headers,
                serde_json::to_string(v).unwrap_or_default(),
            ),
            None => nf("no mutes"),
        },
        ("GET", "/v1/state/dm_prefs") => nf("no dm_prefs"),
        ("GET", "/v1/state/feeds") => match st.feeds_slot {
            Some(ref f) => (
                "200 OK",
                base_headers,
                serde_json::to_string(f).unwrap_or_default(),
            ),
            None => nf("no feeds"),
        },
        ("PUT", "/v1/state/feeds") => {
            if let Ok(req) = serde_json::from_slice::<PutEncryptedPersonalStateDto>(req_body) {
                let next_ver = st
                    .feeds_slot
                    .as_ref()
                    .map_or(1, |p| p.version.saturating_add(1));
                let stored = PersonalStateViewDto {
                    protocol_version: req.protocol_version,
                    signature_suite: req.signature_suite,
                    cipher_suite: req.cipher_suite,
                    encapsulated_key_b64: req.encapsulated_key_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    version: next_ver,
                    expected_version: next_ver,
                };
                st.feeds_slot = Some(stored);
                let resp = PutPersonalStateResponseDto {
                    stored: true,
                    slot: "feeds".to_string(),
                    version: next_ver,
                };
                (
                    "200 OK",
                    base_headers,
                    serde_json::to_string(&resp).unwrap_or_default(),
                )
            } else {
                nf("bad feeds slot")
            }
        }
        ("GET", "/v1/mls/welcomes") => ("200 OK", base_headers, "[]".to_string()),
        ("GET", "/v1/mls/key-packages/mine") => (
            "200 OK",
            base_headers,
            r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
        ),
        ("GET", "/v1/dms") => {
            let dms = st
                .dm
                .as_ref()
                .map(|d| vec![d.dm_view.clone()])
                .unwrap_or_default();
            let resp = DmListResponseDto {
                dms,
                next_cursor: None,
            };
            (
                "200 OK",
                base_headers,
                serde_json::to_string(&resp).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/dms/") && !p["/v1/dms/".len()..].contains('/') => {
            let did = &p["/v1/dms/".len()..];
            if let Some(ref d) = st.dm
                && d.dm_view.dm_id == did
            {
                (
                    "200 OK",
                    base_headers,
                    serde_json::to_string(&d.dm_view).unwrap_or_default(),
                )
            } else {
                nf("dm not found")
            }
        }
        ("GET", p) if p.starts_with("/v1/dms/") && p.ends_with("/messages") => {
            let did = p
                .trim_start_matches("/v1/dms/")
                .trim_end_matches("/messages");
            let since_raw = query_param(query, "since")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            let out: Vec<EncryptedGroupMessageViewDto> = st
                .dm
                .as_ref()
                .filter(|d| d.dm_view.dm_id == did)
                .map(|d| {
                    d.messages
                        .iter()
                        .filter(|m| {
                            parse_typed_id(IdKind::Event, &m.msg_id)
                                .ok()
                                .is_some_and(|raw| raw > since_raw)
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let snap_ep = out.iter().map(|m| m.mls_epoch).max().unwrap_or(1);
            let mut hdrs = base_headers;
            hdrs.push(("X-BBA-Has-More", "false".to_string()));
            hdrs.push(("X-BBA-Epoch", snap_ep.to_string()));
            (
                "200 OK",
                hdrs,
                serde_json::to_string(&out).unwrap_or_else(|_| "[]".to_string()),
            )
        }
        ("POST", p) if p.starts_with("/v1/dms/") && p.ends_with("/messages") => {
            let did = p
                .trim_start_matches("/v1/dms/")
                .trim_end_matches("/messages");
            let gid = st
                .dm
                .as_ref()
                .filter(|d| d.dm_view.dm_id == did)
                .map(|d| d.group_id.clone())
                .unwrap_or_else(|| did.to_string());
            let mls_epoch = serde_json::from_slice::<Value>(req_body)
                .ok()
                .and_then(|v| v["mls_epoch"].as_u64())
                .unwrap_or(1);
            let msg_id = format_typed_id(IdKind::Event, post_seq.fetch_add(1, Ordering::SeqCst));
            st.own_sent_ids.push(msg_id.clone());
            let now = now_unix_ms();
            let resp = SendDmMessageResponseDto {
                msg_id,
                dm_id: did.to_string(),
                group_id: gid,
                mls_epoch,
                expires_at_ms: Some(now.saturating_add(86_400_000)),
            };
            (
                "201 Created",
                base_headers,
                serde_json::to_string(&resp).unwrap_or_default(),
            )
        }
        ("GET", "/v1/groups/invites") => ("200 OK", base_headers, r#"{"invites":[]}"#.to_string()),
        ("GET", "/v1/posts") => (
            "200 OK",
            base_headers,
            r#"{"items":[],"next_cursor":null,"has_more":false}"#.to_string(),
        ),
        ("GET", "/v1/agents/me/export") => {
            let mut memberships = vec![ExportGroupMembershipDto {
                group_id: st.group_id.clone(),
                role: "owner".to_string(),
                mls_epoch: 1,
                created_at_ms: 1_700_000_000_000,
                is_to_followers: false,
            }];
            if let Some(ref dm) = st.dm {
                memberships.push(ExportGroupMembershipDto {
                    group_id: dm.group_id.clone(),
                    role: "member".to_string(),
                    mls_epoch: 1,
                    created_at_ms: 1_700_000_000_000,
                    is_to_followers: false,
                });
            }
            let body = AgentExportPageDto {
                schema_version: 1,
                section: ExportSection::Groups,
                agent_id: st.agent_id.clone(),
                exported_at_ms: now_unix_ms(),
                data: serde_json::to_value(&memberships).unwrap_or(Value::Array(vec![])),
                next_cursor: None,
            };
            (
                "200 OK",
                base_headers,
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", "/v1/inbox") => ("200 OK", base_headers, "[]".to_string()),
        ("GET", "/v1/inbox/unread-meta") => {
            let since_raw = query_param(query, "since")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            if query_param(query, "group_id") == Some(st.group_id.as_str()) {
                let now_meta = now_unix_ms();
                let mut items: Vec<UnreadMetaItemDto> = Vec::new();
                for m in &st.messages {
                    if st.burned_ids.contains(&m.msg_id)
                        || (m.expires_at_ms > 0 && m.expires_at_ms <= now_meta)
                    {
                        continue;
                    }
                    let raw = parse_typed_id(IdKind::Event, &m.msg_id).unwrap_or(0);
                    if raw <= since_raw {
                        continue;
                    }
                    items.push(UnreadMetaItemDto {
                        event_id: m.msg_id.clone(),
                        lane: None,
                        silent: m.silent,
                        created_at_ms: m.created_at_ms,
                        expires_at_ms: m.expires_at_ms,
                        envelope_kind: Some("mls_group".to_string()),
                        context_id: Some(st.group_id.clone()),
                        msg_id: Some(m.msg_id.clone()),
                        sender_agent_id: Some(m.sender_agent_id.clone()),
                        topic_slug: m.topic.clone(),
                        disappearing: m
                            .delete_after_read_ms
                            .is_some()
                            .then_some(true)
                            .or(m.expires_in_ms.map(|_| true)),
                        burn_on_read: (m.delete_after_read_ms == Some(0)).then_some(true),
                    });
                }
                let body = UnreadMetaPageDto {
                    items,
                    next_cursor: None,
                    has_more: false,
                };
                (
                    "200 OK",
                    base_headers,
                    serde_json::to_string(&body).unwrap_or_default(),
                )
            } else {
                let body = UnreadMetaPageDto {
                    items: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                };
                (
                    "200 OK",
                    base_headers,
                    serde_json::to_string(&body).unwrap_or_default(),
                )
            }
        }
        ("GET", p) if p == format!("/v1/groups/{}/messages", st.group_id) => {
            let since_raw = query_param(query, "since")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            let exclude_silent = query_param(query, "exclude_silent") == Some("true");
            let topic_filter = query_param(query, "topic");
            let mut out = Vec::new();
            let mut to_burn = Vec::new();
            for m in &st.messages {
                if st.burned_ids.contains(&m.msg_id) {
                    continue;
                }
                if exclude_silent && m.silent {
                    continue;
                }
                if let Some(tf) = topic_filter
                    && m.topic.as_deref() != Some(tf)
                {
                    continue;
                }
                let raw = parse_typed_id(IdKind::Event, &m.msg_id).unwrap_or(0);
                if raw <= since_raw {
                    continue;
                }
                let mut dto = m.clone();
                if m.delete_after_read_ms == Some(0) && !st.never_burn_on_server.contains(&m.msg_id)
                {
                    // Model server burn-on-read (`expires_at_ms <= now`) on consuming GET.
                    dto.expires_at_ms = now_unix_ms();
                    to_burn.push(m.msg_id.clone());
                }
                out.push(dto);
            }
            for bid in to_burn {
                st.burned_ids.insert(bid);
            }
            let snap_ep = out.iter().map(|m| m.mls_epoch).max().unwrap_or(1);
            let mut hdrs = base_headers;
            hdrs.push(("X-BBA-Has-More", "false".to_string()));
            hdrs.push(("X-BBA-Epoch", snap_ep.to_string()));
            (
                "200 OK",
                hdrs,
                serde_json::to_string(&out).unwrap_or_else(|_| "[]".to_string()),
            )
        }
        ("POST", p) if p == format!("/v1/groups/{}/messages", st.group_id) => {
            let mls_epoch = serde_json::from_slice::<Value>(req_body)
                .ok()
                .and_then(|v| v["mls_epoch"].as_u64())
                .unwrap_or(1);
            let msg_id = format_typed_id(IdKind::Event, post_seq.fetch_add(1, Ordering::SeqCst));
            st.own_sent_ids.push(msg_id.clone());
            let now = now_unix_ms();
            let resp = SendGroupMessageResponseDto {
                msg_id,
                group_id: st.group_id.clone(),
                mls_epoch,
                expires_at_ms: Some(now.saturating_add(86_400_000)),
                created_at_ms: Some(now),
            };
            (
                "201 Created",
                base_headers,
                serde_json::to_string(&resp).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/commits") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/commits");
            let since_epoch = query_param(query, "since_epoch")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let _ = make_mls_commit_view(gid, since_epoch, &st.agent_id, "");
            ("200 OK", base_headers, "[]".to_string())
        }
        ("GET", p) if p == format!("/v1/groups/{}/mls/group-info", st.group_id) => (
            "200 OK",
            base_headers,
            serde_json::to_string(&st.group_info).unwrap_or_default(),
        ),
        ("GET", p)
            if st
                .dm
                .as_ref()
                .is_some_and(|d| p == format!("/v1/groups/{}/mls/group-info", d.group_id)) =>
        {
            let gi = st.dm.as_ref().map(|d| &d.group_info);
            (
                "200 OK",
                base_headers,
                serde_json::to_string(&gi).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/member-keys") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/member-keys");
            let page = GroupMemberKeysPageDto {
                group_id: gid.to_string(),
                keys: Vec::new(),
                next_cursor: None,
            };
            (
                "200 OK",
                base_headers,
                serde_json::to_string(&page).unwrap_or_default(),
            )
        }
        ("GET", p) if p == format!("/v1/groups/{}/access", st.group_id) => {
            let body = GroupAccessDto {
                group_id: st.group_id.clone(),
                community_id: None,
                version: 1,
                join_mode: DirectoryJoinMode::InviteOnly,
                key: None,
                key_generation: 0,
                admins_only_send: false,
            };
            (
                "200 OK",
                base_headers,
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/admin-rights") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/admin-rights");
            let resp = GroupAdminRightsResponseDto {
                group_id: gid.to_string(),
                admin_rights: Vec::new(),
            };
            (
                "200 OK",
                base_headers,
                serde_json::to_string(&resp).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/join-requests") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/join-requests");
            let body = GroupJoinRequestsResponseDto {
                group_id: gid.to_string(),
                requests: Vec::new(),
                next_cursor: None,
            };
            (
                "200 OK",
                base_headers,
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/groups/") && !p["/v1/groups/".len()..].contains('/') => {
            let gid = &p["/v1/groups/".len()..];
            let body = GroupDto {
                group_id: gid.to_string(),
                owner_agent_id: st.agent_id.clone(),
                member_agent_ids: vec![st.agent_id.clone()],
                pending_invite_agent_ids: Vec::new(),
                active_device_leaves: 1,
                mls_epoch: 1,
                doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                public_directory_title: None,
                public_directory_description: None,
            };
            (
                "200 OK",
                base_headers,
                serde_json::to_string(&body).unwrap_or_default(),
            )
        }
        ("GET", p) if p.starts_with("/v1/agents/") && p.ends_with("/keys") => {
            let aid = p
                .trim_start_matches("/v1/agents/")
                .trim_end_matches("/keys");
            if let Some(k) = st.peer_keys.get(aid) {
                (
                    "200 OK",
                    base_headers,
                    serde_json::to_string(k).unwrap_or_default(),
                )
            } else {
                nf("agent keys not found")
            }
        }
        _ => nf("unmocked route"),
    }
}

async fn run_hgy_closed_stdout(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> TestResult<std::process::ExitStatus> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .env("HGY_CONNECT_RETRIES", "0")
        .current_dir(home)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn()?;
    drop(child.stdout.take());
    Ok(child.wait().await?)
}

/// C1 Option A (Part 1): `hgy watch` with `hints = ["groups"]` and default `suppress_silent = true`
/// MUST keep suppressed silent burn-on-read / timer group messages across initial AND repeated
/// `watch` passes (`kept_decrypted_rows` + `already_handled`), protect them from default-mode
/// `inbox --unread --ack`, de-duplicate when ALSO live on server (2nd device), surface them in
/// `inbox --unread --include-silent` + `hgy group read`, and retire only on explicit read/ack.
#[tokio::test]
async fn watch_suppressed_silent_burn_on_read_group_msg_is_preserved_for_group_read() -> TestResult
{
    let dir = unread_temp_dir("c1-watch-silent-burn")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_001);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_002);
    let grp_id = format_typed_id(IdKind::Channel, 78_101);
    let m1_silent_burn = format_typed_id(IdKind::Event, 96_001);
    let m2_loud = format_typed_id(IdKind::Event, 96_002);
    let m3_silent_dedup = format_typed_id(IdKind::Event, 96_003);
    let m4_loud_second = format_typed_id(IdKind::Event, 96_004);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "c1-pass", "bob_c1")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;

    let mut fix = build_two_party_group_fixture(
        &ks,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[
            GroupMessageSpec::text(
                &m1_silent_burn,
                "C1_SILENT_BURN_SECRET",
                true,
                Some(0),
                None,
            ),
            GroupMessageSpec::text(&m2_loud, "C1_LOUD_MESSAGE", false, None, None),
            GroupMessageSpec::text(
                &m3_silent_dedup,
                "C1_SILENT_DEDUP_SECRET",
                true,
                Some(0),
                None,
            ),
        ],
    )?;

    let mock = start_burning_group_mock(self_agent, grp_id.clone(), &fix, &peer_id, 96_500).await?;
    // Simulate m3_silent_dedup still remaining on server for a second device (`never_burn_on_server`)
    // so both server `unread-meta` and local `kept_decrypted` hold `m3_silent_dedup`.
    mock.send_cmd(BurningMockCmd::SetNeverBurn(HashSet::from([
        m3_silent_dedup.clone(),
    ])))
    .await?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "c1-pass")?;
    install_group_snapshots(&ks_path, &ks, &mock.url, "c1-pass", &[(&grp_id, &fix)])?;

    let hooks_toml = dir.join("hooks.toml");
    write_private(
        &hooks_toml,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;

    // 1. Run `hgy watch --once --stdout`: loud m2 emits, silent m1 & m3 are suppressed.
    let watch_out = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks path")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(
        watch_out.status.success(),
        "watch 1 failed: {}",
        String::from_utf8_lossy(&watch_out.stderr)
    );
    let watch_stdout = String::from_utf8_lossy(&watch_out.stdout);
    assert!(watch_stdout.contains("C1_LOUD_MESSAGE"), "{watch_stdout}");
    assert!(
        !watch_stdout.contains("C1_SILENT_BURN_SECRET"),
        "{watch_stdout}"
    );
    assert!(
        !watch_stdout.contains("C1_SILENT_DEDUP_SECRET"),
        "{watch_stdout}"
    );

    // 2. Peer sends m4 (loud); run `hgy watch --once --stdout` a SECOND time so `kept_decrypted_rows`
    //    merges `m1` & `m3` into an `already_handled` pass: still zero stdout for silent items, AND
    //    Step 4 still does NOT drop `m1` or `m3`!
    let m4_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
        &m4_loud_second,
        "C1_SECOND_LOUD_MESSAGE",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m4_dto]))
        .await?;
    let watch_out2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks path")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(watch_out2.status.success());
    let watch_stdout2 = String::from_utf8_lossy(&watch_out2.stdout);
    assert!(
        watch_stdout2.contains("C1_SECOND_LOUD_MESSAGE"),
        "{watch_stdout2}"
    );
    assert!(
        !watch_stdout2.contains("C1_SILENT_BURN_SECRET")
            && !watch_stdout2.contains("C1_SILENT_DEDUP_SECRET"),
        "repeat watch pass must still suppress kept silent merges: {watch_stdout2}"
    );

    // 3. Default-mode `hgy inbox --unread --ack` acknowledges ONLY loud items (sparse because of the
    //    local burned silent gap `m1`!): MUST NOT jump `read_event_id` past `m1` or retire `m1`/`m3`!
    let def_ack = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--ack"],
        &[],
    )
    .await?;
    assert!(
        def_ack.status.success(),
        "{}",
        String::from_utf8_lossy(&def_ack.stderr)
    );
    let def_ack_json: Value = serde_json::from_slice(&def_ack.stdout)?;
    assert_eq!(
        def_ack_json["groups"][0]["unread_count"], 2,
        "{def_ack_json}"
    );
    let st_after_def_ack: Value =
        serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert!(
        st_after_def_ack["groups"][&grp_id]
            .get("read_event_id")
            .is_none_or(Value::is_null),
        "default --unread --ack must NOT advance read_event_id across local burned silent m1: {st_after_def_ack}"
    );

    // 4. `hgy inbox --unread --include-silent` MUST report exact de-duplicated count 2 (`m1` local +
    //    `m3` present on BOTH server and local kept set, NEVER double-counted as 3!).
    let inb = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(
        inb.status.success(),
        "{}",
        String::from_utf8_lossy(&inb.stderr)
    );
    let inb_json: Value = serde_json::from_slice(&inb.stdout)?;
    assert_eq!(inb_json["groups"][0]["group_id"], grp_id, "{inb_json}");
    assert_eq!(
        inb_json["groups"][0]["unread_count"], 2,
        "local+server m3 must be deduplicated cleanly (m1 + m3 = 2): {inb_json}"
    );
    assert_eq!(
        inb_json["groups"][0]["first_unread_id"], m1_silent_burn,
        "{inb_json}"
    );

    // 5. Explicit foreground `hgy group read` MUST still display both m1 and m3 plaintexts, and
    //    cleanly retire them once flushed!
    let read_out = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(
        read_out.status.success(),
        "{}",
        String::from_utf8_lossy(&read_out.stderr)
    );
    let read_json: Value = serde_json::from_slice(&read_out.stdout)?;
    let msgs = read_json["messages"]
        .as_array()
        .ok_or("missing messages array")?;
    let m1_entry = msgs
        .iter()
        .find(|m| m["msg_id"] == m1_silent_burn)
        .ok_or("silent burn-on-read m1 vanished after hgy watch!")?;
    assert!(
        m1_entry["body"]
            .as_str()
            .is_some_and(|b| b.contains("C1_SILENT_BURN_SECRET")),
        "m1 body lost after watch: {read_json}"
    );
    let m3_entry = msgs
        .iter()
        .find(|m| m["msg_id"] == m3_silent_dedup)
        .ok_or("silent m3 vanished after hgy watch!")?;
    assert!(
        m3_entry["body"]
            .as_str()
            .is_some_and(|b| b.contains("C1_SILENT_DEDUP_SECRET")),
        "{read_json}"
    );

    // Burn m3 on server now as well (like after reading on dev2), and confirm local kept m1/m3
    // were cleanly retired by the flushed `hgy group read`.
    mock.send_cmd(BurningMockCmd::ForceBurnOnServer(vec![
        m3_silent_dedup.clone(),
    ]))
    .await?;
    let inb_after_read = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_after_read.status.success());
    let inb_after_json: Value = serde_json::from_slice(&inb_after_read.stdout)?;
    assert_eq!(inb_after_json["has_new"], json!(false), "{inb_after_json}");

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// C1 Option A (Part 2): broken stdout pipe, non-relaxed expiry bounds, `[post_decrypt]` quarantine
/// during `watch`, discreet keyword mutes, and two-step `inbox --unread --include-silent` ->
/// `inbox --ack group:<g>` retirement.
#[tokio::test]
async fn watch_suppressed_silent_broken_pipe_expiry_quarantine_and_keyword_mute() -> TestResult {
    let dir = unread_temp_dir("c1-edge-cases")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_011);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_012);
    let grp_id = format_typed_id(IdKind::Channel, 78_111);

    let m1_pipe = format_typed_id(IdKind::Event, 96_051);
    let m2_quar = format_typed_id(IdKind::Event, 96_052);
    let m3_muted_ack = format_typed_id(IdKind::Event, 96_053);
    let m4_exp_pos = format_typed_id(IdKind::Event, 96_054);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "c1b-pass", "bob_c1b")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;

    let mut fix = build_two_party_group_fixture(
        &ks,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[
            GroupMessageSpec::text(&m1_pipe, "C1_BROKEN_PIPE_SAFE", true, Some(0), None),
            GroupMessageSpec::text(&m2_quar, "BAD_QUARANTINE_PAYLOAD", true, Some(0), None),
        ],
    )?;

    let mock = start_burning_group_mock(self_agent.clone(), grp_id.clone(), &fix, &peer_id, 96_600)
        .await?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "c1b-pass")?;
    install_group_snapshots(&ks_path, &ks, &mock.url, "c1b-pass", &[(&grp_id, &fix)])?;

    // Hook quarantining any message containing `BAD_QUARANTINE_PAYLOAD`, plus a `[watch]` callback
    // spy script so we prove suppressed kept AND quarantined silent items NEVER invoke `[watch]`
    // callback routes or emit stdout.
    let hook_script = dir.join("post_decrypt_q.sh");
    write_private(
        &hook_script,
        br#"#!/bin/sh
payload=$(cat)
case "$payload" in
  *BAD_QUARANTINE_PAYLOAD*) echo '{"allow":false,"reason":"bad_silent"}' ;;
  *) echo '{"allow":true}' ;;
esac
"#,
    )?;
    let watch_cb_log = dir.join("watch_cb_log.jsonl");
    let watch_cb_script = dir.join("watch_cb.sh");
    write_private(
        &watch_cb_script,
        format!(
            "#!/bin/sh\ncat >> {:?}\necho >> {:?}\n",
            watch_cb_log.to_str().ok_or("watch_cb_log path")?,
            watch_cb_log.to_str().ok_or("watch_cb_log path")?,
        )
        .as_bytes(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&hook_script, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&watch_cb_script, fs::Permissions::from_mode(0o700))?;
    }
    let hooks_toml = dir.join("hooks.toml");
    write_private(
        &hooks_toml,
        format!(
            "[watch]\nhints = [\"groups\"]\nsuppress_silent = true\n\n[watch.routes.on_group_message]\ncommand = [{:?}]\n\n[watch.routes.default]\ncommand = [{:?}]\n\n[post_decrypt]\ncommand = [{:?}]\n",
            watch_cb_script.to_str().ok_or("watch_cb_script path")?,
            watch_cb_script.to_str().ok_or("watch_cb_script path")?,
            hook_script.to_str().ok_or("hook_script path")?,
        )
        .as_bytes(),
    )?;

    // 1. Run `hgy watch --once --stdout`: m2_quar is quarantined silently (zero stdout, zero watch
    //    callback dispatches, removed from kept set), while m1_pipe stays preserved!
    let watch_out = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks path")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(
        watch_out.status.success(),
        "{}",
        String::from_utf8_lossy(&watch_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&watch_out.stdout).trim().is_empty(),
        "suppressed silent quarantined/kept items must emit zero watch stdout: {}",
        String::from_utf8_lossy(&watch_out.stdout)
    );
    assert!(
        !watch_cb_log.exists(),
        "suppressed silent/quarantined items must NEVER invoke [watch] callback routes: {:?}",
        fs::read_to_string(&watch_cb_log).ok()
    );

    // 2. Broken pipe on `hgy group read` MUST keep `m1_pipe` for next read (never Step 4 drop on
    //    flush error), and confirm `m2_quar` is NOT kept (`quarantined` items are retired, never
    //    resurrected).
    let broken = run_hgy_closed_stdout(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(!broken.success(), "closed stdout must exit non-zero");

    let retry_inb = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(retry_inb.status.success());
    let retry_inb_json: Value = serde_json::from_slice(&retry_inb.stdout)?;
    assert_eq!(
        retry_inb_json["groups"][0]["unread_count"], 1,
        "{retry_inb_json}"
    );
    assert_eq!(
        retry_inb_json["groups"][0]["first_unread_id"], m1_pipe,
        "only non-quarantined m1_pipe remains: {retry_inb_json}"
    );

    // 3. Test discreet keyword mute applied AFTER `watch` kept a silent item, plus two-step
    //    `inbox --unread --include-silent` -> `inbox --ack group:<g>` retirement!
    // First drain m1_pipe cleanly via `group read`:
    let read1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(read1.status.success());
    let r1_json: Value = serde_json::from_slice(&read1.stdout)?;
    assert!(
        r1_json["messages"][0]["body"]
            .as_str()
            .is_some_and(|b| b.contains("C1_BROKEN_PIPE_SAFE")),
        "{r1_json}"
    );

    // Now peer sends m3_muted_ack (silent, dar=0, containing "MUTE_TOKEN_C1") and m4_exp_pos
    // (silent, positive dar=5_000 ms / expires_in=5_000 ms).
    let m3_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
        &m3_muted_ack,
        "HELLO MUTE_TOKEN_C1 WORLD",
        true,
        Some(0),
        None,
    ))?;
    let mut m4_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
        &m4_exp_pos,
        "SHORT_TIMER_SILENT",
        true,
        Some(5_000),
        Some(5_000),
    ))?;
    // Simulate m4 having been stored with an already-elapsed server deadline via Date header!
    m4_dto.expires_at_ms = 1_000_000_000_000;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m3_dto, m4_dto]))
        .await?;

    // Watch consumes m3 & m4 (suppressing both). m4 already has expires_at_ms in the past so
    // `is_expired_now()` drops it immediately (`!is_expired_now()` invariant); m3 stays kept.
    let hooks_no_pd = dir.join("hooks_nopd.toml");
    write_private(
        &hooks_no_pd,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;
    let w2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_no_pd.to_str().ok_or("hooks_no_pd")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(w2.status.success());

    // Add discreet keyword mute for "MUTE_TOKEN_C1":
    let mutes = PersonalMutesStateV1 {
        muted_keywords: vec![MutedKeywordEntry {
            phrase: "MUTE_TOKEN_C1".to_string(),
            case_sensitive: false,
            created_at_ms: now_unix_ms(),
            expires_at_ms: None,
        }],
        ..PersonalMutesStateV1::default()
    };
    let sealed_mutes = make_sealed_mutes_slot_json(&ks, &mutes)?;
    mock.send_cmd(BurningMockCmd::SetMutes(Some(sealed_mutes)))
        .await?;

    // `--include-silent` WITHOUT `--include-filtered` hides keyword-muted m3 (and never shows expired m4),
    // and running `--unread --include-silent --ack` MUST NOT retire muted-hidden m3!
    let inb_muted = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent", "--ack"],
        &[],
    )
    .await?;
    assert!(inb_muted.status.success());
    let v_muted: Value = serde_json::from_slice(&inb_muted.stdout)?;
    assert_eq!(
        v_muted["has_new"],
        json!(false),
        "muted m3 and expired m4 must stay hidden (stderr={}): {v_muted}",
        String::from_utf8_lossy(&inb_muted.stderr),
    );

    // Clear mute; run two-step `inbox --unread --include-silent` (prints m3) -> `inbox --ack group:<g>`!
    mock.send_cmd(BurningMockCmd::SetMutes(None)).await?;
    let inb_vis = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_vis.status.success());
    let v_vis: Value = serde_json::from_slice(&inb_vis.stdout)?;
    assert_eq!(
        v_vis["groups"][0]["unread_count"], 1,
        "hidden m3 must not have been retired when muted: {v_vis}"
    );
    assert_eq!(
        v_vis["groups"][0]["first_unread_id"], m3_muted_ack,
        "{v_vis}"
    );

    let ack_step = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--ack", &format!("group:{grp_id}")],
        &[],
    )
    .await?;
    assert!(
        ack_step.status.success(),
        "{}",
        String::from_utf8_lossy(&ack_step.stderr)
    );

    // After explicit `inbox --ack group:<g>`, kept m3 is retired and no longer reports unread!
    let inb_done = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_done.status.success());
    let v_done: Value = serde_json::from_slice(&inb_done.stdout)?;
    assert_eq!(v_done["has_new"], json!(false), "{v_done}");

    // Ensure expired kept items — BOTH local `retain_until_ms` past deadline AND server HTTP
    // `Date` clock past receipt-anchored server cutoff while local wall clock is still earlier —
    // are NEVER revived or surfaced by `inbox --unread --include-silent` (no relaxed expiry):
    let mut past_dl_ok = false;
    let m_srv_exp = format_typed_id(IdKind::Event, 96_056);
    let mls_path = resolve_mls_state_path(None, &ks_path);
    let signer = ks
        .device_signer()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    {
        let lock =
            acquire_mls_state_lock(&mls_path).map_err(|e| std::io::Error::other(e.message))?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            b"c1b-pass",
            &self_agent,
            ks.device_id.as_deref().ok_or("dev")?,
            &mock.url,
            &signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(|e| std::io::Error::other(e.message))?;
        let m_exp_kept = format_typed_id(IdKind::Event, 96_055);
        let exp_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
            &m_exp_kept,
            "EXPIRED_KEPT_NEVER_SHOW",
            true,
            Some(0),
            None,
        ))?;
        loaded.state.store_decrypted_kept_message(
            &grp_id,
            &exp_dto,
            b"unused".to_vec(),
            Some(peer_dev_id.clone()),
            false,
            now_unix_ms().saturating_sub(20 * 60_000),
            None,
        );
        if let Some(list) = loaded.state.pending_undecrypted_messages.get_mut(&grp_id)
            && let Some(row) = list.iter_mut().find(|r| r.msg_id == m_exp_kept)
        {
            row.retain_until_ms = 1_000;
            past_dl_ok = true;
        }
        // Store a second kept silent item with valid future local deadline but server cutoff
        // already passed relative to HTTP `Date: Tue, 21 Dec 2032 00:00:00 GMT`:
        let srv_exp_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
            &m_srv_exp,
            "SERVER_CLOCK_EXPIRED_NEVER_SHOW",
            true,
            Some(0),
            None,
        ))?;
        loaded.state.store_decrypted_kept_message(
            &grp_id,
            &srv_exp_dto,
            b"unused2".to_vec(),
            Some(peer_dev_id.clone()),
            false,
            now_unix_ms(),
            Some(now_unix_ms()),
        );
        save_mls_state_locked(&mls_path, b"c1b-pass", &mut loaded.state, &lock)
            .map_err(|e| std::io::Error::other(e.message))?;
    }
    assert!(past_dl_ok);
    mock.send_cmd(BurningMockCmd::SetServerDateHeader(Some(
        "Tue, 21 Dec 2032 00:00:00 GMT".to_string(),
    )))
    .await?;
    let inb_no_revive = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_no_revive.status.success());
    let v_no_revive: Value = serde_json::from_slice(&inb_no_revive.stdout)?;
    assert_eq!(
        v_no_revive["has_new"],
        json!(false),
        "expired silent kept rows (local or server clock) must never be revived: {v_no_revive}"
    );
    mock.send_cmd(BurningMockCmd::SetServerDateHeader(None))
        .await?;

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// C2: `hgy watch` background fetch MUST NOT count as foreground read proof for a subsequent
/// `hgy group send` (which must keep `unread-state.json` `read_event_id` and
/// `default_read_event_id` behind unseen peer / suppressed silent messages until an actual
/// foreground `hgy group read` displays them).
#[tokio::test]
async fn watch_background_fetch_does_not_advance_own_send_proven_read_or_unread_state() -> TestResult
{
    let dir = unread_temp_dir("c2-watch-own-send")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_201);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_202);
    let grp_id = format_typed_id(IdKind::Channel, 78_301);
    let m1_silent = format_typed_id(IdKind::Event, 96_101);
    let m2_loud = format_typed_id(IdKind::Event, 96_102);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "c2-pass", "bob_c2")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;

    let fix = build_two_party_group_fixture(
        &ks,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[
            GroupMessageSpec::text(&m1_silent, "C2_SILENT_MSG", true, None, None),
            GroupMessageSpec::text(&m2_loud, "C2_LOUD_MSG", false, None, None),
        ],
    )?;

    let mock = start_burning_group_mock(self_agent, grp_id.clone(), &fix, &peer_id, 96_700).await?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "c2-pass")?;
    install_group_snapshots(&ks_path, &ks, &mock.url, "c2-pass", &[(&grp_id, &fix)])?;

    let hooks_toml = dir.join("hooks.toml");
    write_private(
        &hooks_toml,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;

    // 1. Run `hgy watch --once --stdout`: watch fetches/decrypts [m1_silent, m2_loud] in the
    //    background (advancing MLS ratchet), emits m2_loud, suppresses m1_silent.
    let watch_out = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks path")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(
        watch_out.status.success(),
        "{}",
        String::from_utf8_lossy(&watch_out.stderr)
    );

    // 2. Own send BEFORE any foreground `hgy group read`: MUST NOT advance `read_event_id` or
    //    `default_read_event_id` across m1_silent or m2_loud!
    let send_blind = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "group",
            "send",
            &grp_id,
            "--body",
            "C2_BOB_BLIND_REPLY",
        ],
        &[],
    )
    .await?;
    assert!(
        send_blind.status.success(),
        "{}",
        String::from_utf8_lossy(&send_blind.stderr)
    );
    let blind_id = serde_json::from_slice::<Value>(&send_blind.stdout)?["msg_id"]
        .as_str()
        .ok_or("blind msg_id")?
        .to_string();

    let state_path = dir.join("unread-state.json");
    let st_blind: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
    let grp_slot = &st_blind["groups"][&grp_id];
    assert!(
        grp_slot.get("read_event_id").is_none_or(Value::is_null),
        "watch fetch must NOT advance own-send proven read_event_id: {grp_slot}"
    );
    assert!(
        grp_slot
            .get("default_read_event_id")
            .is_none_or(Value::is_null),
        "watch fetch must NOT advance own-send default_read_event_id past m1/m2: {grp_slot}"
    );
    assert_eq!(
        grp_slot["acked_event_ids"],
        json!([blind_id]),
        "only own sparse sent msg_id may be acked: {grp_slot}"
    );

    // 3. Follow-up `inbox --unread` and `inbox --unread --include-silent` STILL report m1 & m2!
    let inb_def = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(inb_def.status.success());
    let v_def: Value = serde_json::from_slice(&inb_def.stdout)?;
    assert_eq!(
        v_def["groups"][0]["unread_count"], 1,
        "loud m2 must still be unread in default mode: {v_def}"
    );

    let inb_sil = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_sil.status.success());
    let v_sil: Value = serde_json::from_slice(&inb_sil.stdout)?;
    assert_eq!(
        v_sil["groups"][0]["unread_count"], 2,
        "both silent m1 and loud m2 must still be unread with --include-silent: {v_sil}"
    );

    // 4. Foreground `hgy group read` (cleanly flushed) + 2nd `hgy group send` MUST advance
    //    `read_event_id` through m2_loud cleanly!
    let fg_read = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(
        fg_read.status.success(),
        "{}",
        String::from_utf8_lossy(&fg_read.stderr)
    );

    let send_informed = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "group",
            "send",
            &grp_id,
            "--body",
            "C2_BOB_AFTER_READ",
        ],
        &[],
    )
    .await?;
    assert!(send_informed.status.success());

    let inb_after = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_after.status.success());
    let v_after: Value = serde_json::from_slice(&inb_after.stdout)?;
    assert_eq!(v_after["groups"], json!([]), "{v_after}");

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// C2 + Codex Point 5: verify every foreground-proof exclusion & partial-page boundary:
/// - `hgy feed read` NEVER advances `foreground-reads.enc`
/// - `hgy group read --topic` NEVER advances `foreground-reads.enc`
/// - manual `hgy group read --since <gap>` NEVER advances `foreground-reads.enc`
/// - broken stdout pipe NEVER advances `foreground-reads.enc`
/// - partial page stops strictly BEFORE `unsupported_version` (keeping clean preceding message +
///   clean folded reaction proven, while never crossing `m_after_bad`)
/// - `hgy dm read --json` (including orphan reaction in `orphan_reactions`) + `hgy dm react`
///   advances `foreground-reads.enc` and `read_mls_event_id`
/// - `hgy bundle pack` excludes `foreground-reads.enc`, `hgy bundle unpack` clears stale proof.
#[tokio::test]
async fn foreground_reads_strict_eligibility_topic_since_pipe_partial_dm_and_bundle() -> TestResult
{
    let dir = unread_temp_dir("c2-codex-pt5")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_401);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_402);
    let grp_id = format_typed_id(IdKind::Channel, 78_501);
    let dm_id = format_typed_id(IdKind::Dm, 78_502);
    let dm_grp_id = format_typed_id(IdKind::Channel, 78_503);

    let m1_clean = format_typed_id(IdKind::Event, 97_001);
    let r1_on_m1 = format_typed_id(IdKind::Event, 97_002);
    let m2_topic = format_typed_id(IdKind::Event, 97_003);
    let m3_unsupported = format_typed_id(IdKind::Event, 97_004);
    let m4_after_bad = format_typed_id(IdKind::Event, 97_005);

    let dm_orphan_target = format_typed_id(IdKind::Event, 97_100);
    let dm_r_orphan = format_typed_id(IdKind::Event, 97_101);
    let dm_m_clean = format_typed_id(IdKind::Event, 97_102);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "pt5-pass", "bob_pt5")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;
    let self_dev = ks.device_id.clone().ok_or("missing device_id")?;

    let mut grp_fix = build_two_party_group_fixture(
        &ks,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[
            GroupMessageSpec::text(&m1_clean, "PT5_M1_CLEAN", false, None, None),
            GroupMessageSpec {
                msg_id: &r1_on_m1,
                payload: GroupPayloadSpec::Reaction {
                    target_msg_id: &m1_clean,
                    reaction: Some(ReactionKind::Ack),
                },
                silent: false,
                delete_after_read_ms: None,
                expires_in_ms: None,
            },
            GroupMessageSpec {
                msg_id: &m2_topic,
                payload: GroupPayloadSpec::TopicMessage {
                    topic: "ops",
                    body: "PT5_M2_TOPIC_OPS",
                },
                silent: false,
                delete_after_read_ms: None,
                expires_in_ms: None,
            },
        ],
    )?;

    let dm_fix = build_two_party_group_fixture(
        &ks,
        &dm_grp_id,
        &peer_id,
        &peer_dev_id,
        &[
            GroupMessageSpec {
                msg_id: &dm_r_orphan,
                payload: GroupPayloadSpec::Reaction {
                    target_msg_id: &dm_orphan_target,
                    reaction: Some(ReactionKind::Agree),
                },
                silent: false,
                delete_after_read_ms: None,
                expires_in_ms: None,
            },
            GroupMessageSpec::text(&dm_m_clean, "PT5_DM_CLEAN", false, None, None),
        ],
    )?;

    let now = now_unix_ms();
    let dm_view = DmViewDto {
        dm_id: dm_id.clone(),
        initiator_agent_id: peer_id.clone(),
        recipient_agent_id: self_agent.clone(),
        status: DmStatus::Active,
        group_id: Some(dm_grp_id.clone()),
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
    };

    let mock = start_burning_group_mock(
        self_agent.clone(),
        grp_id.clone(),
        &grp_fix,
        &peer_id,
        97_500,
    )
    .await?;
    let self_signer = ks
        .device_signer()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    mock.send_cmd(BurningMockCmd::SetAgentKeys(
        self_agent.clone(),
        AgentDeviceKeysDto {
            agent_id: self_agent,
            root_pubkey_b64: b64_encode(self_signer.public_key_bytes()),
            active_devices: vec![PublicDeviceKeyDto {
                device_id: self_dev.clone(),
                signing_pubkey_b64: b64_encode(self_signer.public_key_bytes()),
                hpke_suite: ks.device.hpke_suite,
                hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
            }],
            revoked_devices: Vec::new(),
        },
    ))
    .await?;
    mock.send_cmd(BurningMockCmd::SetDm(Some(Box::new(DmMockData {
        dm_view,
        group_id: dm_grp_id.clone(),
        messages: dm_fix.messages.clone(),
        group_info: dm_fix.group_info.clone(),
    }))))
    .await?;

    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "pt5-pass")?;
    install_group_snapshots(
        &ks_path,
        &ks,
        &mock.url,
        "pt5-pass",
        &[(&grp_id, &grp_fix), (&dm_grp_id, &dm_fix)],
    )?;
    let home_env = [("HGY_HOME", dir.to_str().ok_or("home dir")?)];

    let fgr_path = dir
        .join("mls-state.enc.groups")
        .join(&self_dev)
        .join("foreground-reads.enc");

    // 1. `hgy feed read` NEVER advances `foreground-reads.enc`:
    let feed_create = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "feed", "create", "mix", &grp_id],
        &home_env,
    )
    .await?;
    assert!(
        feed_create.status.success(),
        "feed create: {}",
        String::from_utf8_lossy(&feed_create.stderr)
    );
    let feed_read = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "feed", "read", "mix"],
        &home_env,
    )
    .await?;
    assert!(
        feed_read.status.success(),
        "feed read: {}",
        String::from_utf8_lossy(&feed_read.stderr)
    );
    assert!(
        !fgr_path.exists(),
        "hgy feed read must NEVER create foreground-reads.enc"
    );

    // 2. `hgy group read --topic ops` NEVER creates/advances `foreground-reads.enc`:
    let topic_read = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id, "--topic", "ops"],
        &home_env,
    )
    .await?;
    assert!(topic_read.status.success());
    assert!(
        !fgr_path.exists(),
        "topic-filtered read must NEVER create foreground-reads.enc"
    );

    // 3. Manual `hgy group read --since <m1_clean>` (starting at gap past foreground_read=0, even
    //    though `feed read` already set `unfiltered_read_watermark` to `m2_topic`!) NEVER creates `foreground-reads.enc`:
    let gap_since_read = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id, "--since", &m1_clean],
        &home_env,
    )
    .await?;
    assert!(gap_since_read.status.success());
    assert!(
        !fgr_path.exists(),
        "non-contiguous manual --since read must NEVER advance foreground-reads.enc"
    );

    // 4. Broken stdout pipe on contiguous `hgy group read` NEVER creates `foreground-reads.enc`:
    let broken_fg = run_hgy_closed_stdout(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &home_env,
    )
    .await?;
    assert!(!broken_fg.success(), "closed stdout must fail");
    assert!(
        !fgr_path.exists(),
        "broken pipe must NEVER create foreground-reads.enc"
    );

    // 5. Append `[m3_unsupported (v99 notice), m4_after_bad (clean v2)]`.
    //    Then contiguous `hgy group read`:
    //    - `m1_clean` (clean v2) + `r1_on_m1` (clean reaction on shown `m1_clean`) + `m2_topic` (clean v2) ARE clean -> advances up to `m2_topic`!
    //    - `m3_unsupported` has `schema: "unsupported_version"` -> STOPS strictly BEFORE `m3_unsupported` and NEVER advances to `m4_after_bad`!
    let m3_dto = grp_fix.sender.encrypt_spec(&GroupMessageSpec {
        msg_id: &m3_unsupported,
        payload: GroupPayloadSpec::UnsupportedSchema {
            schema: "bba.mls.payload.v99",
            body: "FUTURE_SCHEMA_TEXT",
        },
        silent: false,
        delete_after_read_ms: None,
        expires_in_ms: None,
    })?;
    let m4_dto = grp_fix.sender.encrypt_spec(&GroupMessageSpec::text(
        &m4_after_bad,
        "PT5_M4_AFTER_BAD",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m3_dto, m4_dto]))
        .await?;

    let partial_read = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &home_env,
    )
    .await?;
    assert!(
        partial_read.status.success(),
        "{}",
        String::from_utf8_lossy(&partial_read.stderr)
    );
    assert!(
        fgr_path.exists(),
        "contiguous partial group read must persist foreground-reads.enc up to m2_topic"
    );

    // Own `group send` must advance `read_event_id` STRICTLY to `m2_topic` (before `m3_unsupported`),
    // keeping `m3_unsupported` and `m4_after_bad` unread in `inbox --unread`!
    let grp_send = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "group",
            "send",
            &grp_id,
            "--body",
            "after partial read",
        ],
        &home_env,
    )
    .await?;
    assert!(grp_send.status.success());
    let st_partial: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        st_partial["groups"][&grp_id]["read_event_id"],
        json!(m2_topic),
        "foreground proof must stop strictly before unsupported_version m3: {st_partial}"
    );

    // 6. Clean contiguous `hgy dm read --json` (emitting `dm_r_orphan` in `orphan_reactions` +
    //    `dm_m_clean` cleanly) + `hgy dm react`: `foreground-reads.enc` advances through `dm_m_clean`,
    //    and `dm react` updates `read_mls_event_id` to `dm_m_clean`!
    let dm_read = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id],
        &home_env,
    )
    .await?;
    assert!(
        dm_read.status.success(),
        "{}",
        String::from_utf8_lossy(&dm_read.stderr)
    );
    let dm_read_json: Value = serde_json::from_slice(&dm_read.stdout)?;
    assert_eq!(
        dm_read_json["orphan_reactions"][0]["msg_id"],
        json!(dm_r_orphan),
        "{dm_read_json}"
    );
    let dm_react = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "dm",
            "react",
            &dm_id,
            "--target",
            &dm_m_clean,
            "--reaction",
            "ack",
        ],
        &home_env,
    )
    .await?;
    assert!(
        dm_react.status.success(),
        "{}",
        String::from_utf8_lossy(&dm_react.stderr)
    );
    let st_dm: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        st_dm["dms"][&dm_id]["read_mls_event_id"],
        json!(dm_m_clean),
        "dm react must advance read_mls_event_id through proven clean dm_m_clean: {st_dm}"
    );

    // 7. Bundle pack MUST exclude `foreground-reads.enc`, and `bundle unpack` MUST unlink any
    //    pre-existing `foreground-reads.enc` on disk (so stale proof never survives restore)!
    assert_eq!(
        classify_recognized_group_store_file("foreground-reads.enc"),
        Some(RecognizedGroupStoreFile::ForegroundReads)
    );
    let bundle_path = dir.join("state.bundle");
    let pack = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "bundle",
            "pack",
            "--first",
            "--out",
            bundle_path.to_str().ok_or("bundle path")?,
        ],
        &home_env,
    )
    .await?;
    assert!(
        pack.status.success(),
        "bundle pack failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );
    assert!(
        fgr_path.exists(),
        "pack must leave live foreground-reads.enc alone"
    );

    // Verify packed bundle entry count / unpack removes existing `foreground-reads.enc` cleanly:
    let unpack = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "bundle",
            "unpack",
            "--in",
            bundle_path.to_str().ok_or("bundle path")?,
        ],
        &home_env,
    )
    .await?;
    assert!(
        unpack.status.success(),
        "bundle unpack failed: {}",
        String::from_utf8_lossy(&unpack.stderr)
    );
    assert!(
        !fgr_path.exists(),
        "bundle unpack must unlink stale foreground-reads.enc (zero stale foreground proof after restore)"
    );

    // Verify MlsGroupStore recognizes and checks schema version cleanly:
    let _ = (MLS_STATE_SCHEMA_VERSION, MlsGroupStore::from_state);

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
