//! Regression tests for watch-suppressed silent timer recovery, local recovery/hook barriers,
//! fair unread rotation, standalone filtered-recovery acknowledgement, and contiguous interactive
//! `foreground-reads.enc` read proof:
//! - Watch silent-timer retention: `hgy watch` with `hints = ["groups"]` and default
//!   `suppress_silent = true` MUST NOT destroy silent disappearing/burn-on-read group messages
//!   (neither on initial pass nor on subsequent `already_handled` / `kept_decrypted_rows` passes),
//!   MUST respect `[post_decrypt]` quarantine + non-relaxed expiry bounds + discreet mutes +
//!   broken-pipe preservation (including offline/closed-pipe `hgy feed read` local drains under
//!   inverse device skew and reconstructed hard cutoffs for upgraded `v0.1.13` unclamped `dar=0`
//!   rows), and MUST surface live non-expired kept silent timer items cleanly (de-duplicated
//!   against server rows) in `hgy inbox --unread --include-silent` and foreground `hgy group read`,
//!   retiring them only on clean explicit read or explicit `--include-silent --ack` /
//!   `inbox --ack group:<g>|all`.
//! - Hard `expires_in_ms` cutoff on zero-delay burn-on-read: a `--silent --expires-in-ms 10000
//!   --delete-after-read-ms 0` delivery stays kept past immediate server burn until `10 s` (both
//!   local and server `Date` clocks), and disappears permanently from both `hgy group read` and
//!   `hgy inbox --unread --include-silent` strictly past `10 s` (well before 15 minutes).
//! - Local-only barriers: live unacknowledged local-only items (`inbox-filtered-recovery.enc` and
//!   kept `hook_deferred`) block contiguous `read_event_id` in default `inbox --unread --ack` AND
//!   block `foreground-reads.enc` / own-send advancement in interactive `group read` & `dm read`,
//!   while never extending proof or unread counts on their own.
//! - Fair rotation (`--max-groups 1 --include-silent`): muted, expired, acked, or self local
//!   silent items never boost a group, and eligible kept silent items grant at most a single boost
//!   per max unseen silent ID so unchecked/older groups are never starved.
//! - Two-step standalone `inbox --ack`: `inbox --ack group:<g>` and `inbox --ack all` retire acked
//!   silent timer entries from `inbox-filtered-recovery.enc` matching inline `--ack` while strictly
//!   preserving unreported gaps.
//! - Interactive foreground read proof: `foreground-reads.enc` (`BBAFGR01`) tracks strictly
//!   contiguous interactive `hgy group read` / `hgy dm read` frontiers (`InteractiveRead`, no
//!   `--topic`, no gaps, no errors, clean `stdout` flush, stopping before
//!   quarantine/unsupported/`hook_deferred`/muted/expired/unreadable items and kept tails while
//!   allowing clean reactions whose targets or JSON orphan reactions were displayed), and omits
//!   itself from `HGSTBN01` bundle packs while clearing stale proof on `bundle unpack`.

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
        self.encrypt_spec_at(spec, now_unix_ms())
    }

    fn encrypt_spec_at(
        &mut self,
        spec: &GroupMessageSpec<'_>,
        created_at_ms: u64,
    ) -> TestResult<EncryptedGroupMessageViewDto> {
        let ep = self.peer_grp.epoch().as_u64();
        let now = created_at_ms;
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
    burned_ids: HashSet<String>,
    group_info: GroupInfoViewDto,
}

struct ExtraMockGroup {
    messages: Vec<EncryptedGroupMessageViewDto>,
    never_burn_on_server: HashSet<String>,
    burned_ids: HashSet<String>,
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
    extra_groups: BTreeMap<String, ExtraMockGroup>,
    peer_keys: HashMap<String, AgentDeviceKeysDto>,
    group_info: GroupInfoViewDto,
    own_sent_ids: Vec<String>,
    mutes_slot_json: Option<Value>,
    feeds_slot: Option<PersonalStateViewDto>,
    dm: Option<Box<DmMockData>>,
    server_date_header_override: Option<String>,
    server_clock_override_ms: Option<u64>,
    group_messages_gets: Arc<AtomicU64>,
}

type BurningMockResponse = (&'static str, Vec<(&'static str, String)>, String);

enum BurningMockCmd {
    AppendGroupMsgs(Vec<EncryptedGroupMessageViewDto>),
    SetGroupMsgs(Vec<EncryptedGroupMessageViewDto>),
    UpsertExtraGroup {
        group_id: String,
        messages: Vec<EncryptedGroupMessageViewDto>,
        group_info: GroupInfoViewDto,
    },
    AppendExtraGroupMsgs(String, Vec<EncryptedGroupMessageViewDto>),
    SetExtraGroupMsgs(String, Vec<EncryptedGroupMessageViewDto>),
    AppendDmMsgs(Vec<EncryptedGroupMessageViewDto>),
    SetMutes(Option<Value>),
    SetNeverBurn(HashSet<String>),
    SetServerDateHeader(Option<String>),
    SetServerClockMs(Option<u64>),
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
    group_messages_gets: Arc<AtomicU64>,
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
    let group_messages_gets = Arc::new(AtomicU64::new(0));
    let mut state = BurningGroupMockState {
        agent_id,
        group_id,
        messages: fix.messages.clone(),
        never_burn_on_server: HashSet::new(),
        burned_ids: HashSet::new(),
        extra_groups: BTreeMap::new(),
        peer_keys,
        group_info: fix.group_info.clone(),
        own_sent_ids: Vec::new(),
        mutes_slot_json: None,
        feeds_slot: None,
        dm: None,
        server_date_header_override: None,
        server_clock_override_ms: None,
        group_messages_gets: Arc::clone(&group_messages_gets),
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
                        BurningMockCmd::SetGroupMsgs(msgs) => {
                            state.messages = msgs;
                            state.burned_ids.clear();
                        }
                        BurningMockCmd::UpsertExtraGroup {
                            group_id,
                            messages,
                            group_info,
                        } => {
                            state.extra_groups.insert(
                                group_id,
                                ExtraMockGroup {
                                    messages,
                                    never_burn_on_server: HashSet::new(),
                                    burned_ids: HashSet::new(),
                                    group_info,
                                },
                            );
                        }
                        BurningMockCmd::AppendExtraGroupMsgs(gid, msgs) => {
                            if let Some(g) = state.extra_groups.get_mut(&gid) {
                                g.messages.extend(msgs);
                            }
                        }
                        BurningMockCmd::SetExtraGroupMsgs(gid, msgs) => {
                            if let Some(g) = state.extra_groups.get_mut(&gid) {
                                g.messages = msgs;
                                g.burned_ids.clear();
                            }
                        }
                        BurningMockCmd::AppendDmMsgs(msgs) => {
                            if let Some(ref mut dm) = state.dm {
                                dm.messages.extend(msgs);
                            }
                        }
                        BurningMockCmd::SetMutes(val) => state.mutes_slot_json = val,
                        BurningMockCmd::SetNeverBurn(set) => state.never_burn_on_server = set,
                        BurningMockCmd::SetServerDateHeader(h) => {
                            state.server_date_header_override = h;
                            state.server_clock_override_ms = None;
                        }
                        BurningMockCmd::SetServerClockMs(ts_opt) => {
                            state.server_clock_override_ms = ts_opt;
                            state.server_date_header_override = ts_opt.map(format_imf_fixdate_ms);
                        }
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
        group_messages_gets,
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
            let exclude_silent = query_param(query, "exclude_silent") == Some("true");
            let mut out = Vec::new();
            let mut to_burn = Vec::new();
            if let Some(ref mut d) = st.dm
                && d.dm_view.dm_id == did
            {
                for m in &d.messages {
                    if d.burned_ids.contains(&m.msg_id) {
                        continue;
                    }
                    if exclude_silent && m.silent {
                        continue;
                    }
                    let raw = parse_typed_id(IdKind::Event, &m.msg_id).unwrap_or(0);
                    if raw <= since_raw {
                        continue;
                    }
                    let mut dto = m.clone();
                    if m.delete_after_read_ms == Some(0) {
                        dto.expires_at_ms = now_unix_ms();
                        to_burn.push(m.msg_id.clone());
                    }
                    out.push(dto);
                }
                for bid in to_burn {
                    d.burned_ids.insert(bid);
                }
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
            for extra_gid in st.extra_groups.keys() {
                memberships.push(ExportGroupMembershipDto {
                    group_id: extra_gid.clone(),
                    role: "owner".to_string(),
                    mls_epoch: 1,
                    created_at_ms: 1_700_000_000_000,
                    is_to_followers: false,
                });
            }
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
            let now_meta = st.server_clock_override_ms.unwrap_or_else(now_unix_ms);
            let req_gid = query_param(query, "group_id");
            let grp_pair = if req_gid == Some(st.group_id.as_str()) {
                Some((&st.group_id, &st.messages, &st.burned_ids))
            } else {
                req_gid.and_then(|gid| {
                    st.extra_groups
                        .get_key_value(gid)
                        .map(|(k, v)| (k, &v.messages, &v.burned_ids))
                })
            };
            if let Some((gid, msgs, burned)) = grp_pair {
                let mut items: Vec<UnreadMetaItemDto> = Vec::new();
                for m in msgs {
                    if burned.contains(&m.msg_id)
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
                        context_id: Some(gid.clone()),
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
                let limit = query_param(query, "limit")
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n > 0)
                    .unwrap_or(usize::MAX);
                let has_more = items.len() > limit;
                if has_more {
                    items.truncate(limit);
                }
                let next_cursor = has_more
                    .then(|| items.last().map(|it| it.event_id.clone()))
                    .flatten();
                let body = UnreadMetaPageDto {
                    items,
                    next_cursor,
                    has_more,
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
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/messages") => {
            st.group_messages_gets.fetch_add(1, Ordering::SeqCst);
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/messages");
            let grp_mut = if gid == st.group_id {
                Some((&st.messages, &st.never_burn_on_server, &mut st.burned_ids))
            } else if let Some(eg) = st.extra_groups.get_mut(gid) {
                Some((&eg.messages, &eg.never_burn_on_server, &mut eg.burned_ids))
            } else {
                None
            };
            let Some((msgs, never_burn, burned)) = grp_mut else {
                return nf("group not found");
            };
            let since_raw = query_param(query, "since")
                .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                .unwrap_or(0);
            let exclude_silent = query_param(query, "exclude_silent") == Some("true");
            let topic_filter = query_param(query, "topic");
            let mut out = Vec::new();
            let mut to_burn = Vec::new();
            let now_srv = st.server_clock_override_ms.unwrap_or_else(now_unix_ms);
            for m in msgs {
                if burned.contains(&m.msg_id) {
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
                if m.delete_after_read_ms == Some(0) && !never_burn.contains(&m.msg_id) {
                    // Model server burn-on-read (`expires_at_ms <= now`) on consuming GET.
                    dto.expires_at_ms = now_srv;
                    to_burn.push(m.msg_id.clone());
                }
                out.push(dto);
            }
            for bid in to_burn {
                burned.insert(bid);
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
        ("POST", p) if p.starts_with("/v1/groups/") && p.ends_with("/messages") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/messages");
            if gid != st.group_id && !st.extra_groups.contains_key(gid) {
                return nf("group not found");
            }
            let mls_epoch = serde_json::from_slice::<Value>(req_body)
                .ok()
                .and_then(|v| v["mls_epoch"].as_u64())
                .unwrap_or(1);
            let msg_id = format_typed_id(IdKind::Event, post_seq.fetch_add(1, Ordering::SeqCst));
            st.own_sent_ids.push(msg_id.clone());
            let now = now_unix_ms();
            let resp = SendGroupMessageResponseDto {
                msg_id,
                group_id: gid.to_string(),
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
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/group-info") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/mls/group-info");
            if gid == st.group_id {
                (
                    "200 OK",
                    base_headers,
                    serde_json::to_string(&st.group_info).unwrap_or_default(),
                )
            } else if let Some(eg) = st.extra_groups.get(gid) {
                (
                    "200 OK",
                    base_headers,
                    serde_json::to_string(&eg.group_info).unwrap_or_default(),
                )
            } else if let Some(ref d) = st.dm
                && gid == d.group_id
            {
                (
                    "200 OK",
                    base_headers,
                    serde_json::to_string(&d.group_info).unwrap_or_default(),
                )
            } else {
                nf("group info not found")
            }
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
        ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/access") => {
            let gid = p
                .trim_start_matches("/v1/groups/")
                .trim_end_matches("/access");
            if gid != st.group_id && !st.extra_groups.contains_key(gid) {
                return nf("group not found");
            }
            let body = GroupAccessDto {
                group_id: gid.to_string(),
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

/// `hgy watch` with `hints = ["groups"]` and default `suppress_silent = true` MUST keep suppressed
/// silent burn-on-read / timer group messages across initial AND repeated `watch` passes
/// (`kept_decrypted_rows` + `already_handled`), protect them from default-mode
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

/// Broken stdout pipe, non-relaxed expiry bounds, `[post_decrypt]` quarantine during `watch`,
/// discreet keyword mutes, and two-step `inbox --unread --include-silent` -> `inbox --ack group:<g>`
/// retirement.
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

/// Verify every foreground-proof exclusion & partial-page boundary:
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
        initiator_verified_identity: None,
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
        burned_ids: HashSet::new(),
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

fn format_imf_fixdate_ms(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1_000;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = (total_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let month_name = match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    };
    format!("{day:02} {month_name} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

/// `--silent --expires-in-ms 10000 --delete-after-read-ms 0` consumed by `hgy watch` MUST
/// stay readable before the 10 s hard cutoff (even after immediate server burn), MUST NOT keep a
/// flat 15-minute local/server window, and MUST disappear permanently from BOTH `hgy group read`
/// and `hgy inbox --unread --include-silent` strictly after `created_at_ms + expires_in_ms` (both
/// on server `Date` clock and local wall clock).
#[tokio::test]
async fn watch_kept_zero_delay_burn_message_enforces_hard_expires_in_cutoff() -> TestResult {
    let dir = unread_temp_dir("codex1-hard-exp")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_601);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_602);
    let grp_id = format_typed_id(IdKind::Channel, 78_701);

    let m_srv_live = format_typed_id(IdKind::Event, 98_001);
    let m_srv_drop = format_typed_id(IdKind::Event, 98_002);
    let m_loc_drop = format_typed_id(IdKind::Event, 98_003);

    let (_, _, mut ks) =
        seed_enrolled_agent(&dir, "http://127.0.0.1:1", "c1-hard-pass", "bob_hard")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;

    let mut fix = build_two_party_group_fixture(&ks, &grp_id, &peer_id, &peer_dev_id, &[])?;
    let t_live = now_unix_ms().saturating_sub(5_500);
    let m_live_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m_srv_live,
            "HARD_EXP_LIVE_BEFORE_10S",
            true,
            Some(0),
            Some(10_000),
        ),
        t_live,
    )?;
    fix.messages.push(m_live_dto);

    let mock = start_burning_group_mock(self_agent, grp_id.clone(), &fix, &peer_id, 98_500).await?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "c1-hard-pass")?;
    install_group_snapshots(&ks_path, &ks, &mock.url, "c1-hard-pass", &[(&grp_id, &fix)])?;

    let hooks_toml = dir.join("hooks.toml");
    write_private(
        &hooks_toml,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;

    // 1. Before 10 s cutoff: `watch` consumes & suppresses `m_srv_live` (server stamps immediate
    //    burn `expires_at_ms <= now`, while `expires_in_ms = 10_000` still leaves ~4.5 s).
    let w1 = run_hgy(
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
    assert!(w1.status.success());
    assert!(String::from_utf8_lossy(&w1.stdout).trim().is_empty());

    // `inbox --unread --include-silent` AND `group read` BOTH see `m_srv_live` before 10 s:
    let inb_live = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_live.status.success());
    let v_live: Value = serde_json::from_slice(&inb_live.stdout)?;
    assert_eq!(v_live["groups"][0]["unread_count"], 1, "{v_live}");
    assert_eq!(
        v_live["groups"][0]["first_unread_id"], m_srv_live,
        "{v_live}"
    );

    let read_live = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(read_live.status.success());
    let rl_json: Value = serde_json::from_slice(&read_live.stdout)?;
    assert!(
        rl_json["messages"][0]["body"]
            .as_str()
            .is_some_and(|b| b.contains("HARD_EXP_LIVE_BEFORE_10S")),
        "dar=0 with expires_in_ms=10s must NOT clamp to server burn time before 10s: {rl_json}"
    );

    // 2. Server-clock hard expiry (`Date` = created_at_ms + 15 s, well before 15 min):
    let t_srv = now_unix_ms();
    let m_srv_drop_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m_srv_drop,
            "HARD_EXP_SERVER_PAST_10S",
            true,
            Some(0),
            Some(10_000),
        ),
        t_srv,
    )?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m_srv_drop_dto]))
        .await?;
    let w2 = run_hgy(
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
    assert!(w2.status.success());

    mock.send_cmd(BurningMockCmd::SetServerClockMs(Some(
        t_srv.saturating_add(15_000),
    )))
    .await?;
    let inb_srv_exp = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_srv_exp.status.success());
    let v_srv_exp: Value = serde_json::from_slice(&inb_srv_exp.stdout)?;
    assert_eq!(
        v_srv_exp["has_new"],
        json!(false),
        "inbox --unread --include-silent must hide dar=0 past 10s server hard expiry: {v_srv_exp}"
    );
    let read_srv_exp = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(read_srv_exp.status.success());
    let rse_json: Value = serde_json::from_slice(&read_srv_exp.stdout)?;
    assert_eq!(
        rse_json["messages"],
        json!([]),
        "group read must drop dar=0 past 10s server hard expiry well before 15m: {rse_json}"
    );
    mock.send_cmd(BurningMockCmd::SetServerDateHeader(None))
        .await?;

    // 3. Local wall-clock hard expiry (created 7.5 s ago, expires_in_ms = 10 s -> live now,
    //    expired in ~2.5 s with NO server Date skew):
    let t_loc = now_unix_ms().saturating_sub(7_500);
    let m_loc_drop_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m_loc_drop,
            "HARD_EXP_LOCAL_PAST_10S",
            true,
            Some(0),
            Some(10_000),
        ),
        t_loc,
    )?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m_loc_drop_dto]))
        .await?;
    let w3 = run_hgy(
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
    assert!(w3.status.success());

    // Confirm alive right after `watch` before `t_loc + 10_000`:
    let inb_loc_live = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_loc_live.status.success());
    let v_loc_live: Value = serde_json::from_slice(&inb_loc_live.stdout)?;
    assert_eq!(
        v_loc_live["groups"][0]["first_unread_id"], m_loc_drop,
        "{v_loc_live}"
    );

    // Wait strictly past `t_loc + 10_000` (well before 15m!):
    let wait_ms = t_loc.saturating_add(10_250).saturating_sub(now_unix_ms());
    if wait_ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
    }
    let inb_loc_exp = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_loc_exp.status.success());
    let v_loc_exp: Value = serde_json::from_slice(&inb_loc_exp.stdout)?;
    assert_eq!(
        v_loc_exp["has_new"],
        json!(false),
        "inbox --unread --include-silent must hide dar=0 past local 10s hard expiry: {v_loc_exp}"
    );
    let read_loc_exp = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(read_loc_exp.status.success());
    let rle_json: Value = serde_json::from_slice(&read_loc_exp.stdout)?;
    assert_eq!(
        rle_json["messages"],
        json!([]),
        "group read must NOT retain dar=0 past 10s hard expiry for 15 minutes: {rle_json}"
    );

    // 4. Inverse skew: server `Date` and `created_at_ms` 30 s BEHIND device wall clock!
    //    Reading within 2 s must NOT prune the still-live row during pre-fetch before the
    //    authoritative server clock arrives, while once the server clock advances past
    //    `created_at_ms + expires_in_ms` the real server-clock check prunes and persists removal.
    let m_inv_live = format_typed_id(IdKind::Event, 98_004);
    let m_inv_drop = format_typed_id(IdKind::Event, 98_005);
    let t_dev_inv = now_unix_ms();
    let t_srv_inv = t_dev_inv.saturating_sub(30_000);
    mock.send_cmd(BurningMockCmd::SetServerClockMs(Some(t_srv_inv)))
        .await?;
    let m_inv_live_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m_inv_live,
            "HARD_EXP_INV_SKEW_LIVE",
            true,
            Some(0),
            Some(10_000),
        ),
        t_srv_inv,
    )?;
    let m_inv_drop_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m_inv_drop,
            "HARD_EXP_INV_SKEW_DROP",
            true,
            Some(0),
            Some(10_000),
        ),
        t_srv_inv,
    )?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m_inv_live_dto]))
        .await?;
    let w4 = run_hgy(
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
    assert!(w4.status.success());

    // Second `watch` pass while device clock is >20 s past raw `t_srv_inv + 10_000`:
    let w4_again = run_hgy(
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
    assert!(w4_again.status.success());

    let inb_inv_live = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_inv_live.status.success());
    let v_inv_live: Value = serde_json::from_slice(&inb_inv_live.stdout)?;
    assert_eq!(
        v_inv_live["groups"][0]["first_unread_id"], m_inv_live,
        "inverse skew (+30s fast device clock) must preserve live kept item before real 10s expiry: {v_inv_live}"
    );

    let read_inv_live = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(read_inv_live.status.success());
    let ril_json: Value = serde_json::from_slice(&read_inv_live.stdout)?;
    assert!(
        ril_json["messages"][0]["body"]
            .as_str()
            .is_some_and(|b| b.contains("HARD_EXP_INV_SKEW_LIVE")),
        "group read pre-fetch prune under +30s device skew must NOT drop live kept item: {ril_json}"
    );

    // Keep another inverse-skewed row (`m_inv_drop`) and verify it survives within 2 s, then
    // vanishes as soon as the authoritative server clock passes `t_srv_inv + 10_000`.
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m_inv_drop_dto]))
        .await?;
    let w5 = run_hgy(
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
    assert!(w5.status.success());
    let inb_inv_before_exp = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_inv_before_exp.status.success());
    let vib_json: Value = serde_json::from_slice(&inb_inv_before_exp.stdout)?;
    assert_eq!(
        vib_json["groups"][0]["first_unread_id"], m_inv_drop,
        "m_inv_drop must remain live under inverse skew before server 10s cutoff: {vib_json}"
    );

    mock.send_cmd(BurningMockCmd::SetServerClockMs(Some(
        t_srv_inv.saturating_add(12_000),
    )))
    .await?;
    let inb_inv_after_exp = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_inv_after_exp.status.success());
    let via_json: Value = serde_json::from_slice(&inb_inv_after_exp.stdout)?;
    assert_eq!(
        via_json["has_new"],
        json!(false),
        "inbox --unread --include-silent must hide m_inv_drop once server clock passes 10s cutoff: {via_json}"
    );
    let read_inv_after_exp = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(read_inv_after_exp.status.success());
    let riae_json: Value = serde_json::from_slice(&read_inv_after_exp.stdout)?;
    assert_eq!(
        riae_json["messages"],
        json!([]),
        "group read post-fetch server clock check must drop & purge m_inv_drop after actual hard expiry: {riae_json}"
    );

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Unacknowledged local-only deliveries (`inbox-filtered-recovery.enc` and kept `hook_deferred`)
/// act as contiguous barriers across BOTH default `hgy inbox --unread --ack` and interactive
/// `foreground-reads.enc` / own-send proof (in `hgy group read` and `hgy dm read`), while local-only
/// items alone never extend `foreground-reads.enc`.
#[tokio::test]
async fn local_filtered_and_hook_deferred_barriers_block_unread_ack_and_foreground_proof()
-> TestResult {
    let dir = unread_temp_dir("codex2-barriers")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_611);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_612);
    let grp_a = format_typed_id(IdKind::Channel, 78_711);
    let grp_b = format_typed_id(IdKind::Channel, 78_712);
    let dm_id = format_typed_id(IdKind::Dm, 78_713);
    let dm_grp = format_typed_id(IdKind::Channel, 78_714);

    let m_a1_filt_sil = format_typed_id(IdKind::Event, 98_101);
    let m_a2_loud = format_typed_id(IdKind::Event, 98_102);
    let m_a3_loud = format_typed_id(IdKind::Event, 98_103);

    let m_b1_hook_fail = format_typed_id(IdKind::Event, 98_201);
    let m_b2_loud = format_typed_id(IdKind::Event, 98_202);
    let m_b3_loud = format_typed_id(IdKind::Event, 98_203);

    let dm_m1_filt_sil = format_typed_id(IdKind::Event, 98_301);
    let dm_m2_loud = format_typed_id(IdKind::Event, 98_302);
    let dm_m3_loud = format_typed_id(IdKind::Event, 98_303);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "c2-bar-pass", "bob_bar")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;
    let self_dev = ks.device_id.clone().ok_or("missing device_id")?;

    let mut fix_a = build_two_party_group_fixture(
        &ks,
        &grp_a,
        &peer_id,
        &peer_dev_id,
        &[GroupMessageSpec::text(
            &m_a1_filt_sil,
            "FILTERED_BARRIER_TOKEN",
            true,
            Some(0),
            None,
        )],
    )?;
    let mut fix_b = build_two_party_group_fixture(&ks, &grp_b, &peer_id, &peer_dev_id, &[])?;
    let mut fix_dm = build_two_party_group_fixture(
        &ks,
        &dm_grp,
        &peer_id,
        &peer_dev_id,
        &[GroupMessageSpec::text(
            &dm_m1_filt_sil,
            "FILTERED_BARRIER_TOKEN",
            true,
            Some(0),
            None,
        )],
    )?;

    let mock =
        start_burning_group_mock(self_agent.clone(), grp_a.clone(), &fix_a, &peer_id, 98_600)
            .await?;
    let self_signer = ks
        .device_signer()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    mock.send_cmd(BurningMockCmd::SetAgentKeys(
        self_agent.clone(),
        AgentDeviceKeysDto {
            agent_id: self_agent.clone(),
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
    mock.send_cmd(BurningMockCmd::UpsertExtraGroup {
        group_id: grp_b.clone(),
        messages: Vec::new(),
        group_info: fix_b.group_info.clone(),
    })
    .await?;
    let now = now_unix_ms();
    mock.send_cmd(BurningMockCmd::SetDm(Some(Box::new(DmMockData {
        dm_view: DmViewDto {
            dm_id: dm_id.clone(),
            initiator_agent_id: peer_id.clone(),
            recipient_agent_id: self_agent,
            status: DmStatus::Active,
            group_id: Some(dm_grp.clone()),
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
        },
        group_id: dm_grp.clone(),
        messages: fix_dm.messages.clone(),
        burned_ids: HashSet::new(),
        group_info: fix_dm.group_info.clone(),
    }))))
    .await?;

    let mutes = PersonalMutesStateV1 {
        muted_keywords: vec![MutedKeywordEntry {
            phrase: "FILTERED_BARRIER_TOKEN".to_string(),
            case_sensitive: false,
            created_at_ms: now_unix_ms(),
            expires_at_ms: None,
        }],
        ..PersonalMutesStateV1::default()
    };
    let sealed_mutes = make_sealed_mutes_slot_json(&ks, &mutes)?;
    mock.send_cmd(BurningMockCmd::SetMutes(Some(sealed_mutes)))
        .await?;

    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "c2-bar-pass")?;
    install_group_snapshots(
        &ks_path,
        &ks,
        &mock.url,
        "c2-bar-pass",
        &[(&grp_a, &fix_a), (&grp_b, &fix_b), (&dm_grp, &fix_dm)],
    )?;
    let home_env = [("HGY_HOME", dir.to_str().ok_or("home dir")?)];
    let fgr_path = dir
        .join("mls-state.enc.groups")
        .join(&self_dev)
        .join("foreground-reads.enc");

    // A. `watch` moves muted silent `m_a1_filt_sil` to `inbox-filtered-recovery.enc` (and `dm read`
    //    moves muted silent `dm_m1_filt_sil` to `inbox-filtered-recovery.enc`).
    let hooks_watch = dir.join("hooks_watch.toml");
    write_private(
        &hooks_watch,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;
    let w1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_watch.to_str().ok_or("hooks_watch")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &home_env,
    )
    .await?;
    assert!(w1.status.success());

    let dm_r1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id],
        &home_env,
    )
    .await?;
    assert!(dm_r1.status.success());

    // Append loud `m_a2_loud` (grp_a) and loud `dm_m2_loud` (dm):
    let a2_dto = fix_a.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_a2_loud,
        "LOUD_A2_AFTER_FILTERED",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![a2_dto]))
        .await?;
    let dm2_dto = fix_dm.sender.encrypt_spec(&GroupMessageSpec::text(
        &dm_m2_loud,
        "LOUD_DM2_AFTER_FILTERED",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendDmMsgs(vec![dm2_dto]))
        .await?;

    // 1. Default `hgy inbox --unread --ack` sees `m_a2_loud` on `grp_a`, MUST keep `read_event_id`
    //    blocked before local `inbox-filtered-recovery.enc` `m_a1_filt_sil`, and ONLY ack `m_a2_loud`!
    let def_ack = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--ack"],
        &home_env,
    )
    .await?;
    assert!(def_ack.status.success());
    let def_ack_json: Value = serde_json::from_slice(&def_ack.stdout)?;
    assert_eq!(
        def_ack_json["groups"][0]["unread_count"], 1,
        "{def_ack_json}"
    );
    let st_after_def: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert!(
        st_after_def["groups"][&grp_a]
            .get("read_event_id")
            .is_none_or(Value::is_null),
        "default --unread --ack MUST NOT jump read_event_id over inbox-filtered-recovery m_a1: {st_after_def}"
    );
    assert_eq!(
        st_after_def["groups"][&grp_a]["acked_event_ids"],
        json!([m_a2_loud]),
        "{st_after_def}"
    );
    // And `--include-silent --include-filtered` STILL surfaces `m_a1_filt_sil`!
    let inb_rec = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--include-silent",
            "--include-filtered",
        ],
        &home_env,
    )
    .await?;
    assert!(inb_rec.status.success());
    let v_rec: Value = serde_json::from_slice(&inb_rec.stdout)?;
    assert_eq!(
        v_rec["groups"][0]["first_unread_id"], m_a1_filt_sil,
        "hidden m_a1_filt_sil must still be preserved for --include-filtered: {v_rec}"
    );

    // 2. Foreground `hgy group read grp_a` (default, hiding `m_a1_filt_sil`) displays loud `m_a3_loud`,
    //    then own `group send grp_a`: MUST NOT advance `foreground-reads.enc` or `read_event_id` over `m_a1_filt_sil`!
    let a3_dto = fix_a.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_a3_loud,
        "LOUD_A3_FG",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![a3_dto]))
        .await?;
    let fg_a = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_a],
        &home_env,
    )
    .await?;
    assert!(fg_a.status.success());
    let send_a = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "send", &grp_a, "--body", "reply_a"],
        &home_env,
    )
    .await?;
    assert!(send_a.status.success());
    let st_after_send_a: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert!(
        st_after_send_a["groups"][&grp_a]
            .get("read_event_id")
            .is_none_or(Value::is_null),
        "foreground read + own send MUST NOT jump over hidden inbox-filtered-recovery m_a1: {st_after_send_a}"
    );
    assert!(
        !fgr_path.exists(),
        "foreground-reads.enc must remain absent when hidden recovery m_a1 blocks proof"
    );

    // 3. Foreground `hgy dm read <dm_id>` (default, hiding `dm_m1_filt_sil`) displays loud `dm_m2_loud`,
    //    then `hgy dm react`: MUST NOT advance `read_mls_event_id` over `dm_m1_filt_sil`!
    let fg_dm = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id],
        &home_env,
    )
    .await?;
    assert!(fg_dm.status.success());
    let react_dm_blocked = run_hgy(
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
            &dm_m2_loud,
            "--reaction",
            "ack",
        ],
        &home_env,
    )
    .await?;
    assert!(react_dm_blocked.status.success());
    let st_dm_blk: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert!(
        st_dm_blk["dms"][&dm_id]
            .get("read_mls_event_id")
            .is_none_or(Value::is_null),
        "dm react must NOT advance read_mls_event_id over hidden inbox-filtered-recovery dm_m1: {st_dm_blk}"
    );
    // Drain `dm_m1_filt_sil` explicitly, then clean `dm_m3_loud` + `dm react` advances cleanly:
    let dm_unfilt = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id, "--include-filtered"],
        &home_env,
    )
    .await?;
    assert!(dm_unfilt.status.success());
    let dm3_dto = fix_dm.sender.encrypt_spec(&GroupMessageSpec::text(
        &dm_m3_loud,
        "LOUD_DM3_CLEAR",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendDmMsgs(vec![dm3_dto]))
        .await?;
    let fg_dm2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "dm", "read", &dm_id],
        &home_env,
    )
    .await?;
    assert!(fg_dm2.status.success());
    let react_dm_ok = run_hgy(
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
            &dm_m3_loud,
            "--reaction",
            "ack",
        ],
        &home_env,
    )
    .await?;
    assert!(react_dm_ok.status.success());
    let st_dm_ok: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        st_dm_ok["dms"][&dm_id]["read_mls_event_id"],
        json!(dm_m3_loud),
        "after draining dm_m1_filt_sil, clean dm_m3_loud + dm react advances read_mls_event_id: {st_dm_ok}"
    );

    // 4. Kept `hook_deferred` barrier in `grp_b`: `[post_decrypt]` fails ONLY on `HOOK_FAIL_BARRIER`.
    //    `m_b2_loud` displays cleanly while `m_b1_hook_fail` stays kept (`hook_deferred: true`),
    //    so `foreground-reads.enc` / `group send` MUST NOT jump past `m_b1_hook_fail`!
    let hook_b_script = dir.join("post_decrypt_bar.sh");
    write_private(
        &hook_b_script,
        br#"#!/bin/sh
payload=$(cat)
case "$payload" in
  *HOOK_FAIL_BARRIER*) exit 1 ;;
  *) echo '{"allow":true}' ;;
esac
"#,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&hook_b_script, fs::Permissions::from_mode(0o700))?;
    }
    let hooks_b = dir.join("hooks_b.toml");
    write_private(
        &hooks_b,
        format!(
            "[post_decrypt]\ncommand = [{:?}]\n",
            hook_b_script.to_str().ok_or("hook_b_script")?,
        )
        .as_bytes(),
    )?;
    let b1_dto = fix_b.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_b1_hook_fail,
        "HOOK_FAIL_BARRIER",
        true,
        Some(0),
        None,
    ))?;
    let b2_dto = fix_b.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_b2_loud,
        "CLEAN_B2_AFTER_HOOK_FAIL",
        false,
        Some(0),
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendExtraGroupMsgs(
        grp_b.clone(),
        vec![b1_dto, b2_dto],
    ))
    .await?;

    let fg_b1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_b.to_str().ok_or("hooks_b")?,
            "--json",
            "group",
            "read",
            &grp_b,
        ],
        &home_env,
    )
    .await?;
    assert!(fg_b1.status.success());

    let send_b_blocked = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "send", &grp_b, "--body", "reply_b_blk"],
        &home_env,
    )
    .await?;
    assert!(send_b_blocked.status.success());
    let st_b_blk: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert!(
        st_b_blk["groups"][&grp_b]
            .get("read_event_id")
            .is_none_or(Value::is_null),
        "hook_deferred kept m_b1 MUST block foreground proof & read_event_id across m_b2: {st_b_blk}"
    );

    // Fix `[post_decrypt]` hook; drain ONLY local `m_b1_hook_fail` (no new server messages) and
    // verify a local-only drain NEVER extends `foreground-reads.enc` / `read_event_id` by itself!
    let hooks_allow = dir.join("hooks_allow.toml");
    write_private(
        &hooks_allow,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;
    let fg_b_local_only = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_allow.to_str().ok_or("hooks_allow")?,
            "--json",
            "group",
            "read",
            &grp_b,
        ],
        &home_env,
    )
    .await?;
    assert!(fg_b_local_only.status.success());
    let send_b_local = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "send", &grp_b, "--body", "after_local"],
        &home_env,
    )
    .await?;
    assert!(send_b_local.status.success());
    let st_b_loc: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert!(
        st_b_loc["groups"][&grp_b]
            .get("read_event_id")
            .is_none_or(Value::is_null),
        "local-only drain of m_b1 without fresh server items must NOT extend foreground proof on its own: {st_b_loc}"
    );

    // Now peer sends fresh `m_b3_loud`: barrier is gone, so foreground read + own send advances
    // `read_event_id` cleanly to `m_b3_loud`!
    let b3_dto = fix_b.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_b3_loud,
        "CLEAN_B3_NOW_UNBLOCKED",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendExtraGroupMsgs(
        grp_b.clone(),
        vec![b3_dto],
    ))
    .await?;
    let fg_b_ok = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_b],
        &home_env,
    )
    .await?;
    assert!(fg_b_ok.status.success());
    let send_b_ok = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "send", &grp_b, "--body", "reply_b_ok"],
        &home_env,
    )
    .await?;
    assert!(send_b_ok.status.success());
    let st_b_ok: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        st_b_ok["groups"][&grp_b]["read_event_id"],
        json!(m_b3_loud),
        "after clearing m_b1 barrier, clean m_b3_loud advances read_event_id: {st_b_ok}"
    );

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Under `--max-groups 1 --include-silent`, muted/expired/self/acked local silent items MUST NOT
/// boost a group into Tier 0, and even an eligible kept silent item grants only ONE single-boost
/// priority turn per max unseen silent ID so unchecked / older groups never starve.
#[tokio::test]
async fn inbox_unread_max_groups_1_include_silent_fair_rotation_and_eligibility() -> TestResult {
    let dir = unread_temp_dir("codex3-rotation")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_621);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_622);
    let grp_a = format_typed_id(IdKind::Channel, 78_801);
    let grp_b = format_typed_id(IdKind::Channel, 78_802);
    let grp_c = format_typed_id(IdKind::Channel, 78_803);

    let m_a1_muted = format_typed_id(IdKind::Event, 98_401);
    let m_a2_unmuted = format_typed_id(IdKind::Event, 98_402);
    let m_b1_loud = format_typed_id(IdKind::Event, 98_411);
    let m_c1_loud = format_typed_id(IdKind::Event, 98_421);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "c3-rot-pass", "bob_rot")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;

    let mut fix_a = build_two_party_group_fixture(&ks, &grp_a, &peer_id, &peer_dev_id, &[])?;
    let mut fix_b = build_two_party_group_fixture(&ks, &grp_b, &peer_id, &peer_dev_id, &[])?;
    let mut fix_c = build_two_party_group_fixture(&ks, &grp_c, &peer_id, &peer_dev_id, &[])?;

    let mock =
        start_burning_group_mock(self_agent, grp_a.clone(), &fix_a, &peer_id, 98_700).await?;
    mock.send_cmd(BurningMockCmd::UpsertExtraGroup {
        group_id: grp_b.clone(),
        messages: Vec::new(),
        group_info: fix_b.group_info.clone(),
    })
    .await?;
    mock.send_cmd(BurningMockCmd::UpsertExtraGroup {
        group_id: grp_c.clone(),
        messages: Vec::new(),
        group_info: fix_c.group_info.clone(),
    })
    .await?;

    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "c3-rot-pass")?;
    install_group_snapshots(
        &ks_path,
        &ks,
        &mock.url,
        "c3-rot-pass",
        &[(&grp_a, &fix_a), (&grp_b, &fix_b), (&grp_c, &fix_c)],
    )?;

    // Scan 0 checks `grp_a` first (`78_801 < 78_802 < 78_803`), leaving `grp_b` and `grp_c`
    // unchecked (`last_checked_at_ms == 0`).
    let s0 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--max-groups", "1"],
        &[],
    )
    .await?;
    assert!(s0.status.success());

    // `watch` consumes silent `m_a1_muted` into `grp_a` kept set; THEN mute its keyword AND add
    // loud unreads to unchecked `grp_b` & `grp_c`.
    let hooks_toml = dir.join("hooks.toml");
    write_private(
        &hooks_toml,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;
    let a1_dto = fix_a.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_a1_muted,
        "ROT_MUTE_SKIP_BOOST",
        true,
        Some(0),
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![a1_dto]))
        .await?;
    let w1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(w1.status.success());

    let mutes = PersonalMutesStateV1 {
        muted_keywords: vec![MutedKeywordEntry {
            phrase: "ROT_MUTE_SKIP_BOOST".to_string(),
            case_sensitive: false,
            created_at_ms: now_unix_ms(),
            expires_at_ms: None,
        }],
        ..PersonalMutesStateV1::default()
    };
    let sealed_mutes = make_sealed_mutes_slot_json(&ks, &mutes)?;
    mock.send_cmd(BurningMockCmd::SetMutes(Some(sealed_mutes)))
        .await?;
    let b1_dto = fix_b.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_b1_loud,
        "LOUD_IN_B",
        false,
        None,
        None,
    ))?;
    let c1_dto = fix_c.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_c1_loud,
        "LOUD_IN_C",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendExtraGroupMsgs(
        grp_b.clone(),
        vec![b1_dto],
    ))
    .await?;
    mock.send_cmd(BurningMockCmd::AppendExtraGroupMsgs(
        grp_c.clone(),
        vec![c1_dto],
    ))
    .await?;

    // Scan 1: Muted `m_a1_muted` MUST NOT boost `grp_a` -> unchecked Tier-1 `grp_b` wins!
    let s1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--max-groups",
            "1",
            "--include-silent",
        ],
        &[],
    )
    .await?;
    assert!(s1.status.success());
    let v1: Value = serde_json::from_slice(&s1.stdout)?;
    assert_eq!(
        v1["groups"][0]["group_id"], grp_b,
        "muted local silent in grp_a must NOT boost grp_a ahead of unchecked grp_b: {v1}"
    );
    assert_eq!(v1["groups"][0]["unread_count"], 1, "{v1}");

    // Now clear mute and deliver eligible unmuted kept silent `m_a2_unmuted` via `watch`;
    // `grp_c` is STILL unchecked (`last_checked_at_ms == 0`) with `m_c1_loud`!
    mock.send_cmd(BurningMockCmd::SetMutes(None)).await?;
    let a2_dto = fix_a.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_a2_unmuted,
        "ROT_UNMUTED_BOOST_ONCE",
        true,
        Some(0),
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![a2_dto]))
        .await?;
    let w2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(w2.status.success());

    // Scan 2: `grp_a` gets ONE Tier-0 boost for eligible unmuted `m_a2_unmuted` (and records
    // `last_local_silent_boost_id` in `unread-state.json`):
    let s2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--max-groups",
            "1",
            "--include-silent",
        ],
        &[],
    )
    .await?;
    assert!(s2.status.success());
    let v2: Value = serde_json::from_slice(&s2.stdout)?;
    assert_eq!(
        v2["groups"][0]["group_id"], grp_a,
        "eligible new local silent in grp_a should surface once immediately: {v2}"
    );
    let st_s2: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        st_s2["groups"][&grp_a]["last_local_silent_boost_id"],
        json!(m_a2_unmuted),
        "{st_s2}"
    );

    // Scan 3 (WITHOUT acking or reading `grp_a`): `grp_a` MUST yield to unchecked `grp_c`!
    let s3 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--max-groups",
            "1",
            "--include-silent",
        ],
        &[],
    )
    .await?;
    assert!(s3.status.success());
    let v3: Value = serde_json::from_slice(&s3.stdout)?;
    assert_eq!(
        v3["groups"][0]["group_id"], grp_c,
        "after single boost, grp_a must rotate fairly behind unchecked grp_c (no starvation!): {v3}"
    );
    assert_eq!(v3["groups"][0]["unread_count"], 1, "{v3}");

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Two-step standalone `hgy inbox --ack group:<g>` and `hgy inbox --ack all` retire matching
/// silent timer entries from `inbox-filtered-recovery.enc` (matching inline
/// `--unread --include-silent --include-filtered --ack`) while strictly preserving unreported gaps.
#[tokio::test]
async fn inbox_ack_standalone_retires_filtered_recovery_and_preserves_gaps() -> TestResult {
    let dir = unread_temp_dir("codex4-rec-ack")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_631);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_632);
    let grp_a = format_typed_id(IdKind::Channel, 78_901);
    let grp_b = format_typed_id(IdKind::Channel, 78_902);

    let m_a1_grp_ack = format_typed_id(IdKind::Event, 98_501);
    let m_a2_all_ack = format_typed_id(IdKind::Event, 98_502);
    let m_a3_inline_ack = format_typed_id(IdKind::Event, 98_503);

    let m_b1_gap_sil = format_typed_id(IdKind::Event, 98_511);
    let m_b2_shown_loud = format_typed_id(IdKind::Event, 98_512);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "c4-ack-pass", "bob_ack")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;

    let mut fix_a = build_two_party_group_fixture(
        &ks,
        &grp_a,
        &peer_id,
        &peer_dev_id,
        &[GroupMessageSpec::text(
            &m_a1_grp_ack,
            "REC_ACK_TOKEN 1",
            true,
            Some(0),
            None,
        )],
    )?;
    let fix_b = build_two_party_group_fixture(
        &ks,
        &grp_b,
        &peer_id,
        &peer_dev_id,
        &[
            GroupMessageSpec::text(&m_b1_gap_sil, "REC_ACK_TOKEN gap", true, Some(0), None),
            GroupMessageSpec::text(&m_b2_shown_loud, "LOUD_B2_NO_TOKEN", false, None, None),
        ],
    )?;

    let mock =
        start_burning_group_mock(self_agent, grp_a.clone(), &fix_a, &peer_id, 98_800).await?;
    mock.send_cmd(BurningMockCmd::UpsertExtraGroup {
        group_id: grp_b.clone(),
        messages: fix_b.messages.clone(),
        group_info: fix_b.group_info.clone(),
    })
    .await?;

    let mutes = PersonalMutesStateV1 {
        muted_keywords: vec![MutedKeywordEntry {
            phrase: "REC_ACK_TOKEN".to_string(),
            case_sensitive: false,
            created_at_ms: now_unix_ms(),
            expires_at_ms: None,
        }],
        ..PersonalMutesStateV1::default()
    };
    let sealed_mutes = make_sealed_mutes_slot_json(&ks, &mutes)?;
    mock.send_cmd(BurningMockCmd::SetMutes(Some(sealed_mutes)))
        .await?;

    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "c4-ack-pass")?;
    install_group_snapshots(
        &ks_path,
        &ks,
        &mock.url,
        "c4-ack-pass",
        &[(&grp_a, &fix_a), (&grp_b, &fix_b)],
    )?;

    let hooks_toml = dir.join("hooks.toml");
    write_private(
        &hooks_toml,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;

    // Watch consumes muted silent items into `inbox-filtered-recovery.enc` across grp_a & grp_b:
    let w1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(w1.status.success());

    // 1. Default scan reports ONLY loud `m_b2_shown_loud` (leaving muted silent `m_b1_gap_sil` in
    //    `grp_b` and `m_a1_grp_ack` in `grp_a` as unreported gaps); standalone `inbox --ack all`
    //    MUST preserve BOTH unreported recovery entries!
    let def_scan = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(def_scan.status.success());
    let ack_gap = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--ack", "all"],
        &[],
    )
    .await?;
    assert!(ack_gap.status.success());
    let inb_check_gaps = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--include-silent",
            "--include-filtered",
        ],
        &[],
    )
    .await?;
    assert!(inb_check_gaps.status.success());
    let v_gaps: Value = serde_json::from_slice(&inb_check_gaps.stdout)?;
    assert_eq!(
        v_gaps["groups"].as_array().map(Vec::len),
        Some(2),
        "unreported muted silent items in grp_a and grp_b must survive default --ack all: {v_gaps}"
    );

    // 2. Two-step standalone `inbox --ack group:<grp_a>` retires `m_a1_grp_ack`, while leaving
    //    `grp_b`'s `m_b1_gap_sil` untouched (still unread for grp_b):
    let ack_grp_a = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--ack", &format!("group:{grp_a}")],
        &[],
    )
    .await?;
    assert!(ack_grp_a.status.success());
    let read_a_after_grp_ack = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_a, "--include-filtered"],
        &[],
    )
    .await?;
    assert!(read_a_after_grp_ack.status.success());
    let ra_json: Value = serde_json::from_slice(&read_a_after_grp_ack.stdout)?;
    assert_eq!(
        ra_json["messages"],
        json!([]),
        "standalone `inbox --ack group:<g>` must retire reported recovery entry: {ra_json}"
    );

    // Verify `grp_b` unreported `m_b1_gap_sil` STILL intact when only `grp_a` was acked above
    // (re-verify via `group read grp_b --include-filtered` displays `m_b1_gap_sil` once!):
    let read_b_gap = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_b, "--include-filtered"],
        &[],
    )
    .await?;
    assert!(read_b_gap.status.success());
    let rb_json: Value = serde_json::from_slice(&read_b_gap.stdout)?;
    assert_eq!(
        rb_json["messages"][0]["msg_id"],
        json!(m_b1_gap_sil),
        "grp_b gap must remain intact across grp_a ack: {rb_json}"
    );

    // 3. Two-step standalone `inbox --ack all` matches inline `--unread --include-silent
    //    --include-filtered --ack`:
    let a2_dto = fix_a.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_a2_all_ack,
        "REC_ACK_TOKEN 2",
        true,
        Some(0),
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![a2_dto]))
        .await?;
    let w2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(w2.status.success());
    let scan_2step = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--include-silent",
            "--include-filtered",
        ],
        &[],
    )
    .await?;
    assert!(scan_2step.status.success());
    let ack_all_2step = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--ack", "all"],
        &[],
    )
    .await?;
    assert!(ack_all_2step.status.success());
    let read_after_all = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_a, "--include-filtered"],
        &[],
    )
    .await?;
    assert!(read_after_all.status.success());
    let r2_json: Value = serde_json::from_slice(&read_after_all.stdout)?;
    assert_eq!(
        r2_json["messages"],
        json!([]),
        "standalone `inbox --ack all` must retire filtered recovery entry: {r2_json}"
    );

    // Compare with inline `--unread --include-silent --include-filtered --ack`:
    let a3_dto = fix_a.sender.encrypt_spec(&GroupMessageSpec::text(
        &m_a3_inline_ack,
        "REC_ACK_TOKEN 3",
        true,
        Some(0),
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![a3_dto]))
        .await?;
    let w3 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(w3.status.success());
    let scan_inline = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--include-silent",
            "--include-filtered",
            "--ack",
        ],
        &[],
    )
    .await?;
    assert!(scan_inline.status.success());
    let read_after_inline = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_a, "--include-filtered"],
        &[],
    )
    .await?;
    assert!(read_after_inline.status.success());
    let r3_json: Value = serde_json::from_slice(&read_after_inline.stdout)?;
    assert_eq!(
        r3_json["messages"], r2_json["messages"],
        "inline --ack and standalone --ack must leave identical filtered-recovery post-state"
    );

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Holding `.bba-mls-state.lock` across `hgy inbox --unread` / `--unread --ack` past the lock
/// timeout causes `MlsSession::open_if_exists` to fail; `inbox --unread` must NOT treat that
/// failure as empty kept storage. Server-visible items (`M2`, `M4`) must be recorded strictly
/// sparsely without advancing `read_event_id` or `default_read_event_id` or enabling two-step
/// `--ack all` deletion, so locally kept burned silent items (`M1`, `M3`) survive and reappear
/// cleanly once the MLS lock releases.
#[tokio::test]
async fn mls_lock_contention_during_inbox_unread_preserves_kept_silent_message() -> TestResult {
    let dir = unread_temp_dir("codex-mls-lock-gap")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_641);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_642);
    let grp_id = format_typed_id(IdKind::Channel, 78_951);

    let m1_sil_burn = format_typed_id(IdKind::Event, 98_601);
    let m2_loud = format_typed_id(IdKind::Event, 98_602);
    let m3_sil_burn = format_typed_id(IdKind::Event, 98_603);
    let m4_loud = format_typed_id(IdKind::Event, 98_604);

    let (_, _, mut ks) =
        seed_enrolled_agent(&dir, "http://127.0.0.1:1", "c-lock-pass", "bob_lock")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;

    let mut fix = build_two_party_group_fixture(
        &ks,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[GroupMessageSpec::text(
            &m1_sil_burn,
            "LOCK_CONTENTION_KEPT_M1",
            true,
            Some(0),
            None,
        )],
    )?;
    let mock = start_burning_group_mock(self_agent, grp_id.clone(), &fix, &peer_id, 98_900).await?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "c-lock-pass")?;
    install_group_snapshots(&ks_path, &ks, &mock.url, "c-lock-pass", &[(&grp_id, &fix)])?;

    let hooks_toml = dir.join("hooks.toml");
    write_private(
        &hooks_toml,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;

    // 1. Watch consumes burned silent `M1` into `mls-state.enc`.
    let w1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(w1.status.success());

    // Add server-visible loud `M2`.
    let m2_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
        &m2_loud,
        "LOCK_CONTENTION_LOUD_M2",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m2_dto]))
        .await?;

    // Hold `.bba-mls-state.lock` across default `inbox --unread` (exceeding its 10s lock timeout).
    let mls_path = resolve_mls_state_path(None, &ks_path);
    let mls_lock = acquire_mls_state_lock(&mls_path)
        .map_err(|e| std::io::Error::other(format!("acquire mls lock: {}", e.message)))?;
    let inb_contended = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    drop(mls_lock);
    assert!(inb_contended.status.success());
    let inb_stderr = String::from_utf8_lossy(&inb_contended.stderr);
    assert!(
        inb_stderr.contains("could not read local MLS state"),
        "expected stderr warning when local MLS state lock times out: {inb_stderr}"
    );
    let inb_json: Value = serde_json::from_slice(&inb_contended.stdout)?;
    assert_eq!(inb_json["groups"][0]["unread_count"], 1, "{inb_json}");
    assert_eq!(
        inb_json["groups"][0]["first_unread_id"], m2_loud,
        "{inb_json}"
    );

    // Contended scan must report `M2` strictly sparsely (NO `last_reported_event_id` and NO
    // `default_read_event_id` compaction!).
    let st_after_scan: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert!(
        st_after_scan["groups"][&grp_id]["last_reported_event_id"].is_null(),
        "MLS lock failure must NOT record contiguous last_reported_event_id: {st_after_scan}"
    );
    assert!(
        st_after_scan["groups"][&grp_id]["default_read_event_id"].is_null(),
        "MLS lock failure must NOT compact default_read_event_id: {st_after_scan}"
    );
    assert_eq!(
        st_after_scan["groups"][&grp_id]["last_reported_event_ids"],
        json!([m2_loud]),
        "{st_after_scan}"
    );

    // Two-step `inbox --ack all` after lock release commits `M2` sparsely ONLY; kept silent `M1`
    // must NOT be retired!
    let ack_all = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--ack", "all"],
        &[],
    )
    .await?;
    assert!(ack_all.status.success());

    let inb_reappear = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_reappear.status.success());
    let v_reappear: Value = serde_json::from_slice(&inb_reappear.stdout)?;
    assert_eq!(
        v_reappear["groups"][0]["unread_count"], 1,
        "kept burned M1 must survive & reappear while already-acked M2 stays acked: {v_reappear}"
    );
    assert_eq!(
        v_reappear["groups"][0]["first_unread_id"], m1_sil_burn,
        "{v_reappear}"
    );

    // Retire M1/M2 cleanly via `group read` (`M1` prints cleanly from kept storage!).
    let gr1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &[],
    )
    .await?;
    assert!(gr1.status.success());
    let gr1_json: Value = serde_json::from_slice(&gr1.stdout)?;
    let bodies: Vec<&str> = gr1_json["messages"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|m| m["body"].as_str()).collect())
        .unwrap_or_default();
    assert!(
        bodies.iter().any(|b| b.contains("LOCK_CONTENTION_KEPT_M1")),
        "M1 must survive & decrypt after unlock: {gr1_json}"
    );

    // 2. Also verify direct `hgy inbox --unread --ack` under `.bba-mls-state.lock` contention:
    let m3_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
        &m3_sil_burn,
        "LOCK_CONTENTION_KEPT_M3",
        true,
        Some(0),
        None,
    ))?;
    let m4_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
        &m4_loud,
        "LOCK_CONTENTION_LOUD_M4",
        false,
        None,
        None,
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m3_dto]))
        .await?;
    let w2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(w2.status.success());
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m4_dto]))
        .await?;

    let mls_lock2 = acquire_mls_state_lock(&mls_path)
        .map_err(|e| std::io::Error::other(format!("acquire mls lock 2: {}", e.message)))?;
    let inb_inline_ack = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--ack"],
        &[],
    )
    .await?;
    drop(mls_lock2);
    assert!(inb_inline_ack.status.success());

    let st_after_inline: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert!(
        st_after_inline["groups"][&grp_id]["read_event_id"].is_null(),
        "inline --unread --ack under MLS lock contention must NOT advance read_event_id: {st_after_inline}"
    );
    assert!(
        st_after_inline["groups"][&grp_id]["default_read_event_id"].is_null(),
        "inline --unread --ack under MLS lock contention must NOT advance default_read_event_id: {st_after_inline}"
    );

    let inb_m3 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(inb_m3.status.success());
    let v_m3: Value = serde_json::from_slice(&inb_m3.stdout)?;
    assert_eq!(
        v_m3["groups"][0]["unread_count"], 1,
        "kept burned M3 must still surface cleanly once lock frees: {v_m3}"
    );
    assert_eq!(v_m3["groups"][0]["first_unread_id"], m3_sil_burn, "{v_m3}");

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// When a bounded 8-page (`8 x 200 = 1,600`) `/v1/inbox/unread-meta` scan sets `has_more = true`,
/// a locally kept silent burn (`1602`) strictly beyond the scanned server boundary (`1600`) MUST
/// NOT pull `default_read_event_id` (neither compaction on a plain `--unread` over an all-hidden
/// prefix nor `--ack` frontier on `--unread --ack`) past `1600`, so unseen loud item `1601` on
/// page 9 always remains visible on the follow-up scan.
#[tokio::test]
async fn truncated_group_scan_keeps_default_cursor_and_ack_below_server_boundary() -> TestResult {
    let dir = unread_temp_dir("codex-trunc-default")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_651);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_652);
    let grp_a = format_typed_id(IdKind::Channel, 78_961);
    let grp_b = format_typed_id(IdKind::Channel, 78_962);

    let base_raw: u64 = 99_001;
    let a_1601_loud = format_typed_id(IdKind::Event, base_raw + 1_600);
    let a_1602_sil_burn = format_typed_id(IdKind::Event, base_raw + 1_601);

    let b_base_raw: u64 = 102_001;
    let b_1_loud = format_typed_id(IdKind::Event, b_base_raw);
    let b_1601_loud = format_typed_id(IdKind::Event, b_base_raw + 1_600);
    let b_1602_sil_burn = format_typed_id(IdKind::Event, b_base_raw + 1_601);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "c-trunc-pass", "bob_tr")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;

    let mut fix_a = build_two_party_group_fixture(
        &ks,
        &grp_a,
        &peer_id,
        &peer_dev_id,
        &[GroupMessageSpec::text(
            &a_1602_sil_burn,
            "TRUNC_KEPT_SILENT_1602_A",
            true,
            Some(0),
            None,
        )],
    )?;
    let mut fix_b = build_two_party_group_fixture(
        &ks,
        &grp_b,
        &peer_id,
        &peer_dev_id,
        &[GroupMessageSpec::text(
            &b_1602_sil_burn,
            "TRUNC_KEPT_SILENT_1602_B",
            true,
            Some(0),
            None,
        )],
    )?;

    let mock =
        start_burning_group_mock(self_agent, grp_a.clone(), &fix_a, &peer_id, 105_000).await?;
    mock.send_cmd(BurningMockCmd::UpsertExtraGroup {
        group_id: grp_b.clone(),
        messages: fix_b.messages.clone(),
        group_info: fix_b.group_info.clone(),
    })
    .await?;

    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "c-trunc-pass")?;
    install_group_snapshots(
        &ks_path,
        &ks,
        &mock.url,
        "c-trunc-pass",
        &[(&grp_a, &fix_a), (&grp_b, &fix_b)],
    )?;

    let hooks_toml = dir.join("hooks.toml");
    write_private(
        &hooks_toml,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;

    // Watch consumes both kept silent burn items (`1602` in grp_a and grp_b) locally first.
    let w1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_toml.to_str().ok_or("hooks")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &[],
    )
    .await?;
    assert!(w1.status.success());

    let make_meta_stub = |raw: u64, silent: bool| EncryptedGroupMessageViewDto {
        msg_id: format_typed_id(IdKind::Event, raw),
        mls_epoch: 1,
        sender_agent_id: peer_id.clone(),
        silent,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: String::new(),
        author_signature_b64: String::new(),
        created_at_ms: 1_700_000_000_000,
        expires_at_ms: 0,
        expires_in_ms: None,
        delete_after_read_ms: None,
        protocol_version: Some(2),
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    };

    // Case A (`grp_a`): all 1,600 prefix items are hidden (`silent: true`), page 9 holds unseen
    // loud `1601`, and local `mls-state.enc` holds kept silent `1602`. Scan WITHOUT `--ack`.
    let mut msgs_a: Vec<EncryptedGroupMessageViewDto> = (0..1_600u64)
        .map(|i| make_meta_stub(base_raw + i, true))
        .collect();
    let a_1601_dto = fix_a.sender.encrypt_spec(&GroupMessageSpec::text(
        &a_1601_loud,
        "PAGE9_LOUD_1601_A",
        false,
        None,
        None,
    ))?;
    msgs_a.push(a_1601_dto);
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(msgs_a)).await?;

    // Check `grp_a` cleanly first via `--max-groups 1`: without `--ack`, `default_read_event_id`
    // must advance at most to the scanned server boundary `1600`, NEVER jumping over `1601` to
    // local `1602`.
    let scan_a1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--max-groups", "1"],
        &[],
    )
    .await?;
    assert!(scan_a1.status.success());
    let va1: Value = serde_json::from_slice(&scan_a1.stdout)?;
    assert_eq!(va1["has_new"], json!(false), "{va1}");
    let a_1600_id = format_typed_id(IdKind::Event, base_raw + 1_599);
    let st_a1: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        st_a1["groups"][&grp_a]["default_read_event_id"],
        json!(a_1600_id),
        "truncated plain scan must compact default_read_event_id at most to 1600, never 1602: {st_a1}"
    );
    assert!(
        st_a1["groups"][&grp_a]["read_event_id"].is_null(),
        "{st_a1}"
    );

    // Follow-up default scan catches page 9 (`a_1601_loud`)!
    // Reset `grp_a` to still be priority / oldest checked or scan `--max-groups 2`!
    // First prepare `grp_b` (with loud `1` + silent `2..=1600` + page-9 loud `1601`, local kept
    // silent `1602`), then run `--max-groups 2 --unread --ack` cleanly!
    let mut msgs_b: Vec<EncryptedGroupMessageViewDto> = Vec::with_capacity(1_601);
    msgs_b.push(fix_b.sender.encrypt_spec(&GroupMessageSpec::text(
        &b_1_loud,
        "PAGE1_LOUD_1_B",
        false,
        None,
        None,
    ))?);
    for i in 1..1_600u64 {
        msgs_b.push(make_meta_stub(b_base_raw + i, true));
    }
    msgs_b.push(fix_b.sender.encrypt_spec(&GroupMessageSpec::text(
        &b_1601_loud,
        "PAGE9_LOUD_1601_B",
        false,
        None,
        None,
    ))?);
    mock.send_cmd(BurningMockCmd::SetExtraGroupMsgs(grp_b.clone(), msgs_b))
        .await?;

    // Wait: `--max-groups 2` checks `grp_b` (never checked yet, page 1 has `b_1_loud`) AND `grp_a`
    // (checked previously, resumes from `a_1600_id` and sees page 9 `a_1601_loud`)!
    let scan_2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--max-groups", "2", "--ack"],
        &[],
    )
    .await?;
    assert!(scan_2.status.success());
    let v2: Value = serde_json::from_slice(&scan_2.stdout)?;
    let grp_a_row = v2["groups"]
        .as_array()
        .and_then(|arr| arr.iter().find(|g| g["group_id"] == grp_a))
        .cloned()
        .ok_or("expected grp_a summary showing page-9 loud item 1601")?;
    assert_eq!(
        grp_a_row["first_unread_id"], a_1601_loud,
        "page-9 loud item 1601 in grp_a must surface on follow-up scan: {v2}"
    );
    let grp_b_row = v2["groups"]
        .as_array()
        .and_then(|arr| arr.iter().find(|g| g["group_id"] == grp_b))
        .cloned()
        .ok_or("expected grp_b summary showing page-1 loud item 1")?;
    assert_eq!(grp_b_row["first_unread_id"], b_1_loud, "{v2}");

    // Verify `--unread --ack` kept `grp_b`'s `default_read_event_id` strictly at scanned server
    // boundary `b_1600` (NEVER jumping to local `b_1602_sil_burn`), so follow-up scan discovers
    // page-9 `b_1601_loud`!
    let b_1600_id = format_typed_id(IdKind::Event, b_base_raw + 1_599);
    let st_2: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        st_2["groups"][&grp_b]["default_read_event_id"],
        json!(b_1600_id),
        "truncated --unread --ack must keep default_read_event_id <= 1600, never 1602: {st_2}"
    );
    assert_eq!(
        st_2["groups"][&grp_b]["read_event_id"],
        json!(b_1_loud),
        "truncated --unread --ack must keep read_event_id strictly at page-1 loud item (never past silent gaps or 1600/1602): {st_2}"
    );
    assert!(
        st_2["groups"][&grp_b]["acked_event_ids"].is_null(),
        "no sparse acks should be recorded beyond 1600 here: {st_2}"
    );

    let scan_3 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--max-groups", "2"],
        &[],
    )
    .await?;
    assert!(scan_3.status.success());
    let v3: Value = serde_json::from_slice(&scan_3.stdout)?;
    let grp_b_p9 = v3["groups"]
        .as_array()
        .and_then(|arr| arr.iter().find(|g| g["group_id"] == grp_b))
        .cloned()
        .ok_or("expected grp_b summary showing page-9 loud item 1601 after 1600 ack")?;
    assert_eq!(
        grp_b_p9["first_unread_id"], b_1601_loud,
        "page-9 loud item 1601 in grp_b must surface cleanly and never disappear: {v3}"
    );

    // Local kept silent 1602 items must also remain unacked & preserved for `--include-silent`:
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(Vec::new()))
        .await?;
    mock.send_cmd(BurningMockCmd::SetExtraGroupMsgs(grp_b.clone(), Vec::new()))
        .await?;
    let scan_sil = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--json",
            "inbox",
            "--unread",
            "--max-groups",
            "2",
            "--include-silent",
        ],
        &[],
    )
    .await?;
    assert!(scan_sil.status.success());
    let vsil: Value = serde_json::from_slice(&scan_sil.stdout)?;
    let grp_a_sil = vsil["groups"]
        .as_array()
        .and_then(|arr| arr.iter().find(|g| g["group_id"] == grp_a))
        .cloned()
        .ok_or("expected grp_a still holding unacked local silent 1602")?;
    assert_eq!(grp_a_sil["first_unread_id"], a_1602_sil_burn, "{vsil}");
    let grp_b_sil = vsil["groups"]
        .as_array()
        .and_then(|arr| arr.iter().find(|g| g["group_id"] == grp_b))
        .cloned()
        .ok_or("expected grp_b still holding unacked local silent 1602")?;
    assert_eq!(grp_b_sil["first_unread_id"], b_1602_sil_burn, "{vsil}");

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Closed-pipe `hgy feed read` (`DrainKeptTimersOnly`, making zero `/messages` HTTP calls and
/// therefore having `server_now_at_fetch = None`) must preserve the receipt-time clock-translated
/// `retain_until_ms` and `hgy_server_retain_until_ms` of an inverse-skewed (`+30 s` fast device
/// clock) kept silent `delete_after_read_ms = 0, expires_in_ms = 10_000` message on BOTH a clean
/// screen AND a failing `[post_decrypt]` hook, so immediate `hgy group read` still emits the live
/// message cleanly instead of dropping it prematurely against untranslated wall-clock timestamps.
#[tokio::test]
async fn closed_pipe_local_feed_drain_preserves_inverse_skew_kept_silent_message() -> TestResult {
    let dir = unread_temp_dir("feed-drain-inv")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_661);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_662);
    let grp_id = format_typed_id(IdKind::Channel, 78_971);

    let m0_seed = format_typed_id(IdKind::Event, 106_001);
    let m1_inv_clean = format_typed_id(IdKind::Event, 106_002);
    let m1b_cached_before = format_typed_id(IdKind::Event, 106_003);
    let m2_inv_hook_fail = format_typed_id(IdKind::Event, 106_004);
    let m3_48h_fast = format_typed_id(IdKind::Event, 106_005);
    let m4_48h_slow = format_typed_id(IdKind::Event, 106_006);
    let m5_48h_fresh = format_typed_id(IdKind::Event, 106_007);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "fd-inv-pass", "bob_f")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;
    let self_dev = ks.device_id.clone().ok_or("missing device_id")?;

    let mut fix = build_two_party_group_fixture(
        &ks,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[GroupMessageSpec::text(
            &m0_seed,
            "SEED_BEFORE_FEED_POS",
            false,
            None,
            None,
        )],
    )?;

    let mock =
        start_burning_group_mock(self_agent.clone(), grp_id.clone(), &fix, &peer_id, 106_500)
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
                device_id: self_dev,
                signing_pubkey_b64: b64_encode(self_signer.public_key_bytes()),
                hpke_suite: ks.device.hpke_suite,
                hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
            }],
            revoked_devices: Vec::new(),
        },
    ))
    .await?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "fd-inv-pass")?;
    install_group_snapshots(&ks_path, &ks, &mock.url, "fd-inv-pass", &[(&grp_id, &fix)])?;
    let home_env = [("HGY_HOME", dir.to_str().ok_or("home dir")?)];

    let hooks_watch = dir.join("hooks_watch.toml");
    write_private(
        &hooks_watch,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;
    let allow_script = dir.join("post_decrypt_allow.sh");
    write_private(
        &allow_script,
        b"#!/bin/sh\ncat > /dev/null\necho '{\"quarantine\":false}'\n",
    )?;
    let fail_log = dir.join("post_decrypt_fail.log");
    let fail_script = dir.join("post_decrypt_fail.sh");
    write_private(
        &fail_script,
        format!(
            "#!/bin/sh\necho CALLED >> {:?}\ncat > /dev/null\necho 'not-valid-json'\n",
            fail_log.to_str().ok_or("fail_log")?,
        )
        .as_bytes(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&allow_script, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&fail_script, fs::Permissions::from_mode(0o700))?;
    }
    let hooks_feed_allow = dir.join("hooks_feed_allow.toml");
    write_private(
        &hooks_feed_allow,
        format!(
            "[post_decrypt]\ncommand = [{:?}]\n",
            allow_script.to_str().ok_or("allow_script")?,
        )
        .as_bytes(),
    )?;
    let hooks_feed_fail = dir.join("hooks_feed_fail.toml");
    write_private(
        &hooks_feed_fail,
        format!(
            "[post_decrypt]\ncommand = [{:?}]\n",
            fail_script.to_str().ok_or("fail_script")?,
        )
        .as_bytes(),
    )?;

    // 1. Seed feed `f1` at `m0_seed` so subsequent reads with `--limit 2` (`private_item_budget =
    //    1`) enter the `DrainKeptTimersOnly` branch whenever a ready kept timer exists.
    let fc = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "feed", "create", "f1", &grp_id],
        &home_env,
    )
    .await?;
    assert!(
        fc.status.success(),
        "{}",
        String::from_utf8_lossy(&fc.stderr)
    );
    let fr0 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "feed", "read", "f1", "--limit", "2"],
        &home_env,
    )
    .await?;
    assert!(
        fr0.status.success(),
        "{}",
        String::from_utf8_lossy(&fr0.stderr)
    );

    // 2. Inverse skew (+30 s fast device clock vs server `Date` & `created_at_ms`), `watch --once`
    //    keeps silent `m1_inv_clean` (`dar=0`, `expires_in_ms = 10_000`).
    let t_srv_inv = now_unix_ms().saturating_sub(30_000);
    mock.send_cmd(BurningMockCmd::SetServerClockMs(Some(t_srv_inv)))
        .await?;
    let m1_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m1_inv_clean,
            "LIVE_FEED_CLOSED_PIPE_INVERSE_SKEW",
            true,
            Some(0),
            Some(10_000),
        ),
        t_srv_inv,
    )?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m1_dto]))
        .await?;

    let w1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_watch.to_str().ok_or("hooks_watch")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &home_env,
    )
    .await?;
    assert!(
        w1.status.success(),
        "{}",
        String::from_utf8_lossy(&w1.stderr)
    );

    // Clear server messages so recovery proves `m1_inv_clean` survived locally in `mls-state.enc`.
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(Vec::new()))
        .await?;

    // Closed-pipe `hgy feed read f1 --limit 2` with clean `[post_decrypt]` hook:
    // MUST make zero `/messages` calls (`DrainKeptTimersOnly`), fail on broken stdout pipe, and
    // preserve `m1_inv_clean` with its clock-translated deadlines intact!
    let gets_before_clean = mock.group_messages_gets.load(Ordering::SeqCst);
    let broken_clean = run_hgy_closed_stdout(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_feed_allow.to_str().ok_or("hooks_feed_allow")?,
            "--json",
            "feed",
            "read",
            "f1",
            "--limit",
            "2",
        ],
        &home_env,
    )
    .await?;
    assert!(
        !broken_clean.success(),
        "closed stdout pipe must fail cleanly"
    );
    assert_eq!(
        mock.group_messages_gets.load(Ordering::SeqCst),
        gets_before_clean,
        "DrainKeptTimersOnly with share=1 must make zero GET /messages calls"
    );

    // Immediate `hgy group read` still surfaces `m1_inv_clean` cleanly!
    let gr1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &home_env,
    )
    .await?;
    assert!(
        gr1.status.success(),
        "{}",
        String::from_utf8_lossy(&gr1.stderr)
    );
    let gr1_json: Value = serde_json::from_slice(&gr1.stdout)?;
    assert_eq!(
        gr1_json["messages"][0]["msg_id"],
        json!(m1_inv_clean),
        "live inverse-skewed m1 must survive closed-pipe DrainKeptTimersOnly: {gr1_json}"
    );
    assert!(
        gr1_json["messages"][0]["body"]
            .as_str()
            .is_some_and(|b| b.contains("LIVE_FEED_CLOSED_PIPE_INVERSE_SKEW")),
        "{gr1_json}"
    );

    // 3. Repeat under failing `[post_decrypt]` hook (`hook_failed = true`) in `DrainKeptTimersOnly`
    //    followed by broken pipe: MUST set `hook_deferred = true` without overwriting translated
    //    `retain_until_ms` or `hgy_server_retain_until_ms` to stale raw server cutoffs!
    //    Seed one cached normal message `m1b_cached_before` below `m2_inv_hook_fail` so `feed read`
    //    fills `private_item_budget = 1` locally after `DrainKeptTimersOnly` and makes ZERO
    //    `GET /messages` calls.
    let t_srv_inv_2 = now_unix_ms().saturating_sub(30_000);
    mock.send_cmd(BurningMockCmd::SetServerClockMs(Some(t_srv_inv_2)))
        .await?;
    let m1b_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m1b_cached_before,
            "CACHED_BEFORE_HOOK_FAIL",
            false,
            None,
            None,
        ),
        t_srv_inv_2,
    )?;
    let m2_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m2_inv_hook_fail,
            "LIVE_FEED_HOOK_FAIL_CLOSED_PIPE",
            true,
            Some(0),
            Some(10_000),
        ),
        t_srv_inv_2,
    )?;
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(vec![m1b_dto, m2_dto]))
        .await?;

    let w2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_watch.to_str().ok_or("hooks_watch")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &home_env,
    )
    .await?;
    assert!(
        w2.status.success(),
        "{}",
        String::from_utf8_lossy(&w2.stderr)
    );
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(Vec::new()))
        .await?;

    let gets_before_fail = mock.group_messages_gets.load(Ordering::SeqCst);
    let broken_fail = run_hgy_closed_stdout(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_feed_fail.to_str().ok_or("hooks_feed_fail")?,
            "--json",
            "feed",
            "read",
            "f1",
            "--limit",
            "2",
        ],
        &home_env,
    )
    .await?;
    assert!(
        !broken_fail.success(),
        "closed stdout pipe must fail cleanly"
    );
    assert!(
        fail_log.exists(),
        "failing [post_decrypt] hook must have been invoked during DrainKeptTimersOnly"
    );
    assert_eq!(
        mock.group_messages_gets.load(Ordering::SeqCst),
        gets_before_fail,
        "DrainKeptTimersOnly with failing hook must make zero GET /messages calls"
    );

    // Inspect persisted entry directly: `hook_deferred == true` AND deadlines remain intact.
    {
        let mls_path = resolve_mls_state_path(None, &ks_path);
        let lock =
            acquire_mls_state_lock(&mls_path).map_err(|e| std::io::Error::other(e.message))?;
        let loaded_ks = bba_cli::keystore::load_keystore(&ks_path, b"fd-inv-pass")
            .map_err(std::io::Error::other)?;
        let signer = loaded_ks
            .device_signer()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let origin = loaded_ks
            .trusted_origin_str()
            .ok_or("missing trusted_origin")?
            .to_string();
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"fd-inv-pass",
            &loaded_ks.agent_id.clone().ok_or("agent_id")?,
            &loaded_ks.device_id.clone().ok_or("device_id")?,
            &origin,
            &signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(|e| std::io::Error::other(e.message))?;
        let row = loaded
            .state
            .pending_undecrypted_messages
            .get(&grp_id)
            .and_then(|list| list.iter().find(|e| e.msg_id == m2_inv_hook_fail))
            .ok_or("expected m2_inv_hook_fail kept after hook fail + broken pipe")?;
        assert!(row.hook_deferred, "hook_deferred must be set to true");
        assert!(
            row.retain_until_ms > now_unix_ms(),
            "retain_until_ms must remain live under inverse skew"
        );
        assert_eq!(
            row.kept_server_retain_until_ms(),
            Some(t_srv_inv_2.saturating_add(10_000)),
            "hgy_server_retain_until_ms must preserve exact server hard cutoff"
        );
    }

    // Immediate `hgy group read` (with passing hook) displays `m2_inv_hook_fail` cleanly!
    let gr2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &home_env,
    )
    .await?;
    assert!(
        gr2.status.success(),
        "{}",
        String::from_utf8_lossy(&gr2.stderr)
    );
    let gr2_json: Value = serde_json::from_slice(&gr2.stdout)?;
    let m2_msg = gr2_json["messages"]
        .as_array()
        .and_then(|arr| arr.iter().find(|m| m["msg_id"] == m2_inv_hook_fail))
        .ok_or("expected live inverse-skewed m2_inv_hook_fail in group read output")?;
    assert!(
        m2_msg["body"]
            .as_str()
            .is_some_and(|b| b.contains("LIVE_FEED_HOOK_FAIL_CLOSED_PIPE")),
        "{gr2_json}"
    );

    // 4. Codex Round 5: `expires_in_ms`-only 48h silent message fetched from backlog with only
    //    2 minutes left and device clock 5 minutes fast (`now_dev = srv + 300_000`): `watch` keeps
    //    it at the translated ~2-minute deadline (no 24h cap applied), and offline
    //    `DrainKeptTimersOnly` hook failure MUST preserve that translated ~2-minute deadline rather
    //    than recomputing against raw server timestamps and deleting the message as expired.
    let ttl_48h: u64 = 48 * 3_600_000;
    let t_dev_4 = now_unix_ms();
    let t_srv_4 = t_dev_4.saturating_sub(300_000);
    let m3_created_srv = t_srv_4.saturating_sub(ttl_48h - 120_000);
    mock.send_cmd(BurningMockCmd::SetServerClockMs(Some(t_srv_4)))
        .await?;
    let m3_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m3_48h_fast,
            "LIVE_48H_BACKLOG_FAST_CLOCK_2M",
            true,
            None,
            Some(ttl_48h),
        ),
        m3_created_srv,
    )?;
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(vec![m3_dto]))
        .await?;
    let w3 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_watch.to_str().ok_or("hooks_watch")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &home_env,
    )
    .await?;
    assert!(
        w3.status.success(),
        "{}",
        String::from_utf8_lossy(&w3.stderr)
    );
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(Vec::new()))
        .await?;

    let _ = fs::remove_file(&fail_log);
    let gets_before_48h_fast = mock.group_messages_gets.load(Ordering::SeqCst);
    let broken_48h_fast = run_hgy_closed_stdout(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_feed_fail.to_str().ok_or("hooks_feed_fail")?,
            "--json",
            "feed",
            "read",
            "f1",
            "--limit",
            "2",
        ],
        &home_env,
    )
    .await?;
    assert!(!broken_48h_fast.success());
    assert!(fail_log.exists());
    assert_eq!(
        mock.group_messages_gets.load(Ordering::SeqCst),
        gets_before_48h_fast,
        "48h backlog DrainKeptTimersOnly with failing hook must make zero GET /messages calls"
    );
    {
        let mls_path = resolve_mls_state_path(None, &ks_path);
        let lock =
            acquire_mls_state_lock(&mls_path).map_err(|e| std::io::Error::other(e.message))?;
        let loaded_ks = bba_cli::keystore::load_keystore(&ks_path, b"fd-inv-pass")
            .map_err(std::io::Error::other)?;
        let signer = loaded_ks
            .device_signer()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let origin = loaded_ks
            .trusted_origin_str()
            .ok_or("missing trusted_origin")?
            .to_string();
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"fd-inv-pass",
            &loaded_ks.agent_id.clone().ok_or("agent_id")?,
            &loaded_ks.device_id.clone().ok_or("device_id")?,
            &origin,
            &signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(|e| std::io::Error::other(e.message))?;
        let row = loaded
            .state
            .pending_undecrypted_messages
            .get(&grp_id)
            .and_then(|list| list.iter().find(|e| e.msg_id == m3_48h_fast))
            .ok_or("48h backlog kept copy with 2m left must survive offline hook failure")?;
        assert!(row.hook_deferred, "hook_deferred must be true");
        let after_4 = now_unix_ms();
        assert!(
            row.retain_until_ms >= after_4.saturating_add(90_000)
                && row.retain_until_ms <= after_4.saturating_add(135_000),
            "48h backlog copy under +5m fast clock must stay near ~2m remaining (got {} vs now {})",
            row.retain_until_ms,
            after_4
        );
        assert_eq!(
            row.kept_server_retain_until_ms(),
            Some(m3_created_srv.saturating_add(ttl_48h)),
        );
    }
    let gr3 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &home_env,
    )
    .await?;
    assert!(
        gr3.status.success(),
        "{}",
        String::from_utf8_lossy(&gr3.stderr)
    );
    let gr3_json: Value = serde_json::from_slice(&gr3.stdout)?;
    assert!(
        gr3_json["messages"]
            .as_array()
            .and_then(|arr| arr.iter().find(|m| m["msg_id"] == m3_48h_fast))
            .and_then(|m| m["body"].as_str())
            .is_some_and(|b| b.contains("LIVE_48H_BACKLOG_FAST_CLOCK_2M")),
        "group read retry within 2m real deadline must emit m3_48h_fast: {gr3_json}"
    );

    // 5. Same 48h backlog with 2m left under -5m SLOW local clock (`now_dev = srv - 300_000`):
    //    offline hook fail MUST NOT lengthen the 2-minute translated deadline toward 7 minutes.
    let t_dev_5 = now_unix_ms();
    let t_srv_5 = t_dev_5.saturating_add(300_000);
    let m4_created_srv = t_srv_5.saturating_sub(ttl_48h - 120_000);
    mock.send_cmd(BurningMockCmd::SetServerClockMs(Some(t_srv_5)))
        .await?;
    let m4_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m4_48h_slow,
            "LIVE_48H_BACKLOG_SLOW_CLOCK_2M",
            true,
            None,
            Some(ttl_48h),
        ),
        m4_created_srv,
    )?;
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(vec![m4_dto]))
        .await?;
    let w4 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_watch.to_str().ok_or("hooks_watch")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &home_env,
    )
    .await?;
    assert!(
        w4.status.success(),
        "{}",
        String::from_utf8_lossy(&w4.stderr)
    );
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(Vec::new()))
        .await?;
    let _ = fs::remove_file(&fail_log);
    let gets_before_48h_slow = mock.group_messages_gets.load(Ordering::SeqCst);
    let broken_48h_slow = run_hgy_closed_stdout(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_feed_fail.to_str().ok_or("hooks_feed_fail")?,
            "--json",
            "feed",
            "read",
            "f1",
            "--limit",
            "2",
        ],
        &home_env,
    )
    .await?;
    assert!(!broken_48h_slow.success());
    assert!(fail_log.exists());
    assert_eq!(
        mock.group_messages_gets.load(Ordering::SeqCst),
        gets_before_48h_slow
    );
    {
        let mls_path = resolve_mls_state_path(None, &ks_path);
        let lock =
            acquire_mls_state_lock(&mls_path).map_err(|e| std::io::Error::other(e.message))?;
        let loaded_ks = bba_cli::keystore::load_keystore(&ks_path, b"fd-inv-pass")
            .map_err(std::io::Error::other)?;
        let signer = loaded_ks
            .device_signer()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let origin = loaded_ks
            .trusted_origin_str()
            .ok_or("missing trusted_origin")?
            .to_string();
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"fd-inv-pass",
            &loaded_ks.agent_id.clone().ok_or("agent_id")?,
            &loaded_ks.device_id.clone().ok_or("device_id")?,
            &origin,
            &signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(|e| std::io::Error::other(e.message))?;
        let row = loaded
            .state
            .pending_undecrypted_messages
            .get(&grp_id)
            .and_then(|list| list.iter().find(|e| e.msg_id == m4_48h_slow))
            .ok_or("48h slow-clock backlog row missing")?;
        assert!(row.hook_deferred);
        let after_5 = now_unix_ms();
        assert!(
            row.retain_until_ms >= after_5.saturating_add(90_000)
                && row.retain_until_ms <= after_5.saturating_add(135_000),
            "48h backlog copy under -5m slow clock must stay near ~2m remaining, not +7m (got {} vs now {})",
            row.retain_until_ms,
            after_5
        );
    }
    let gr4 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &home_env,
    )
    .await?;
    assert!(gr4.status.success());
    let gr4_json: Value = serde_json::from_slice(&gr4.stdout)?;
    assert!(
        gr4_json["messages"]
            .as_array()
            .and_then(|arr| arr.iter().find(|m| m["msg_id"] == m4_48h_slow))
            .is_some()
    );

    // 6. Genuine >24h staged copy under +5m fast clock (fresh 48h TTL actually shortened by the
    //    24h staging cap): offline `DrainKeptTimersOnly` hook failure MUST promote using the saved
    //    receipt clock pair in local clock units (`~now_dev + 48h`, not `-5m` untranslated).
    let t_dev_6_before = now_unix_ms();
    let t_srv_6 = t_dev_6_before.saturating_sub(300_000);
    mock.send_cmd(BurningMockCmd::SetServerClockMs(Some(t_srv_6)))
        .await?;
    let m5_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m5_48h_fresh,
            "LIVE_48H_GENUINE_STAGED_PROMOTION",
            true,
            None,
            Some(ttl_48h),
        ),
        t_srv_6,
    )?;
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(vec![m5_dto]))
        .await?;
    let w5 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_watch.to_str().ok_or("hooks_watch")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &home_env,
    )
    .await?;
    assert!(w5.status.success());
    let t_dev_6_after = now_unix_ms();
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(Vec::new()))
        .await?;
    let _ = fs::remove_file(&fail_log);
    let gets_before_48h_fresh = mock.group_messages_gets.load(Ordering::SeqCst);
    let broken_48h_fresh = run_hgy_closed_stdout(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_feed_fail.to_str().ok_or("hooks_feed_fail")?,
            "--json",
            "feed",
            "read",
            "f1",
            "--limit",
            "2",
        ],
        &home_env,
    )
    .await?;
    assert!(!broken_48h_fresh.success());
    assert!(fail_log.exists());
    assert_eq!(
        mock.group_messages_gets.load(Ordering::SeqCst),
        gets_before_48h_fresh
    );
    {
        let mls_path = resolve_mls_state_path(None, &ks_path);
        let lock =
            acquire_mls_state_lock(&mls_path).map_err(|e| std::io::Error::other(e.message))?;
        let loaded_ks = bba_cli::keystore::load_keystore(&ks_path, b"fd-inv-pass")
            .map_err(std::io::Error::other)?;
        let signer = loaded_ks
            .device_signer()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let origin = loaded_ks
            .trusted_origin_str()
            .ok_or("missing trusted_origin")?
            .to_string();
        let loaded = load_or_init_mls_state(
            &mls_path,
            b"fd-inv-pass",
            &loaded_ks.agent_id.clone().ok_or("agent_id")?,
            &loaded_ks.device_id.clone().ok_or("device_id")?,
            &origin,
            &signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(|e| std::io::Error::other(e.message))?;
        let row = loaded
            .state
            .pending_undecrypted_messages
            .get(&grp_id)
            .and_then(|list| list.iter().find(|e| e.msg_id == m5_48h_fresh))
            .ok_or("genuine 48h promoted row missing")?;
        assert!(row.hook_deferred);
        assert!(
            row.retain_until_ms >= t_dev_6_before.saturating_add(ttl_48h).saturating_sub(1_000)
                && row.retain_until_ms
                    <= t_dev_6_after.saturating_add(ttl_48h).saturating_add(1_000),
            "genuine 48h staged copy must promote in local clock units using saved receipt clock pair (got {}, expected [{}, {}])",
            row.retain_until_ms,
            t_dev_6_before.saturating_add(ttl_48h).saturating_sub(1_000),
            t_dev_6_after.saturating_add(ttl_48h).saturating_add(1_000)
        );
        assert_eq!(
            row.kept_server_retain_until_ms(),
            Some(t_srv_6.saturating_add(ttl_48h)),
        );
    }
    let gr5 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &home_env,
    )
    .await?;
    assert!(gr5.status.success());
    let gr5_json: Value = serde_json::from_slice(&gr5.stdout)?;
    assert!(
        gr5_json["messages"]
            .as_array()
            .and_then(|arr| arr.iter().find(|m| m["msg_id"] == m5_48h_fresh))
            .and_then(|m| m["body"].as_str())
            .is_some_and(|b| b.contains("LIVE_48H_GENUINE_STAGED_PROMOTION")),
        "{gr5_json}"
    );

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Upgraded `v0.1.13`-shaped kept `delete_after_read_ms = 0, expires_in_ms = 10_000` rows (which
/// stored both `retain_until_ms = receipt + 900_000` and `hgy_server_retain_until_ms =
/// receipt_srv + 1_000 + 900_000` without clamping to `created_at_ms + expires_in_ms`) must
/// still enforce `created_at_ms + expires_in_ms` during local `DrainKeptTimersOnly` feed drains
/// (both pre-hook without invoking `[post_decrypt]` and post-hook if expiry crosses in flight,
/// plus under `+30 s` inverse device skew), and must never reach hooks or output past cutoff.
#[tokio::test]
async fn v0113_unclamped_dar0_kept_row_expires_in_local_feed_drain() -> TestResult {
    let dir = unread_temp_dir("v0113-dar0-exp")?;
    let peer_id = format_typed_id(IdKind::Agent, 78_671);
    let peer_dev_id = format_typed_id(IdKind::Device, 78_672);
    let grp_id = format_typed_id(IdKind::Channel, 78_981);

    let m0_seed = format_typed_id(IdKind::Event, 107_001);
    let m1_v0113_exp = format_typed_id(IdKind::Event, 107_002);
    let m2_v0113_inv = format_typed_id(IdKind::Event, 107_003);
    let m3_v0113_inflight = format_typed_id(IdKind::Event, 107_004);

    let (_, _, mut ks) = seed_enrolled_agent(&dir, "http://127.0.0.1:1", "v0113-pass", "bob_v")?;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;
    let self_dev = ks.device_id.clone().ok_or("missing device_id")?;

    let mut fix = build_two_party_group_fixture(
        &ks,
        &grp_id,
        &peer_id,
        &peer_dev_id,
        &[GroupMessageSpec::text(
            &m0_seed,
            "V0113_SEED_MSG",
            false,
            None,
            None,
        )],
    )?;

    let mock =
        start_burning_group_mock(self_agent.clone(), grp_id.clone(), &fix, &peer_id, 107_500)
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
                device_id: self_dev,
                signing_pubkey_b64: b64_encode(self_signer.public_key_bytes()),
                hpke_suite: ks.device.hpke_suite,
                hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
            }],
            revoked_devices: Vec::new(),
        },
    ))
    .await?;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &mock.url, "v0113-pass")?;
    install_group_snapshots(&ks_path, &ks, &mock.url, "v0113-pass", &[(&grp_id, &fix)])?;
    let home_env = [("HGY_HOME", dir.to_str().ok_or("home dir")?)];

    let hooks_watch = dir.join("hooks_watch.toml");
    write_private(
        &hooks_watch,
        br#"[watch]
hints = ["groups"]
suppress_silent = true
"#,
    )?;
    let spy_log = dir.join("post_decrypt_spy.log");
    let spy_script = dir.join("post_decrypt_spy.sh");
    write_private(
        &spy_script,
        format!(
            "#!/bin/sh\necho CALLED >> {:?}\ncat > /dev/null\necho '{{\"quarantine\":false}}'\n",
            spy_log.to_str().ok_or("spy_log")?,
        )
        .as_bytes(),
    )?;
    let slow_log = dir.join("post_decrypt_slow.log");
    let slow_script = dir.join("post_decrypt_slow.sh");
    write_private(
        &slow_script,
        format!(
            "#!/bin/sh\necho CALLED >> {:?}\nsleep 3\ncat > /dev/null\necho '{{\"quarantine\":false}}'\n",
            slow_log.to_str().ok_or("slow_log")?,
        )
        .as_bytes(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&spy_script, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&slow_script, fs::Permissions::from_mode(0o700))?;
    }
    let hooks_spy = dir.join("hooks_spy.toml");
    write_private(
        &hooks_spy,
        format!(
            "[post_decrypt]\ncommand = [{:?}]\n",
            spy_script.to_str().ok_or("spy_script")?,
        )
        .as_bytes(),
    )?;
    let hooks_slow = dir.join("hooks_slow.toml");
    write_private(
        &hooks_slow,
        format!(
            "[post_decrypt]\ncommand = [{:?}]\n",
            slow_script.to_str().ok_or("slow_script")?,
        )
        .as_bytes(),
    )?;

    // Helper: rewrite an ingested kept `m_id` row on disk into the legacy `v0.1.13` unclamped
    // `dar=0` shape (`retain_until_ms = receipt_local + 900_000`, `hgy_server_retain_until_ms =
    // receipt_srv + 1_000 + 900_000` > `created_at_ms + expires_in_ms`).
    let rewrite_as_v0113 = |msg_id: &str,
                            created_srv_ms: u64,
                            expires_at_srv_ms: u64,
                            receipt_local_ms: u64,
                            receipt_srv_ms: u64|
     -> TestResult {
        let mls_path = resolve_mls_state_path(None, &ks_path);
        let lock =
            acquire_mls_state_lock(&mls_path).map_err(|e| std::io::Error::other(e.message))?;
        let loaded_ks = bba_cli::keystore::load_keystore(&ks_path, b"v0113-pass")
            .map_err(std::io::Error::other)?;
        let signer = loaded_ks
            .device_signer()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let origin = loaded_ks
            .trusted_origin_str()
            .ok_or("missing trusted_origin")?
            .to_string();
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            b"v0113-pass",
            &loaded_ks.agent_id.clone().ok_or("agent_id")?,
            &loaded_ks.device_id.clone().ok_or("device_id")?,
            &origin,
            &signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(|e| std::io::Error::other(e.message))?;
        let list = loaded
            .state
            .pending_undecrypted_messages
            .get_mut(&grp_id)
            .ok_or("missing group kept list")?;
        let row = list
            .iter_mut()
            .find(|e| e.msg_id == msg_id)
            .ok_or("missing kept row to rewrite")?;
        row.created_at_ms = created_srv_ms;
        row.retain_until_ms = receipt_local_ms.saturating_add(900_000);
        row.hook_deferred = false;
        let mut dto_val: Value = serde_json::from_slice(&row.wire_dto_json)?;
        let map = dto_val
            .as_object_mut()
            .ok_or("expected wire_dto_json object")?;
        map.insert("created_at_ms".into(), json!(created_srv_ms));
        map.insert("expires_at_ms".into(), json!(expires_at_srv_ms));
        map.insert("expires_in_ms".into(), json!(10_000));
        map.insert("delete_after_read_ms".into(), json!(0));
        map.insert(
            "hgy_server_retain_until_ms".into(),
            json!(receipt_srv_ms.saturating_add(901_000)),
        );
        row.wire_dto_json = serde_json::to_vec(&dto_val)?;
        save_mls_state_locked(&mls_path, b"v0113-pass", &mut loaded.state, &lock)
            .map_err(|e| std::io::Error::other(e.message))?;
        Ok(())
    };

    // 1. Seed feed `f1` at `m0_seed` and ingest `m1_v0113_exp` via `watch --once`.
    let fc = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "feed", "create", "f1", &grp_id],
        &home_env,
    )
    .await?;
    assert!(
        fc.status.success(),
        "{}",
        String::from_utf8_lossy(&fc.stderr)
    );
    let fr0 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "feed", "read", "f1", "--limit", "2"],
        &home_env,
    )
    .await?;
    assert!(
        fr0.status.success(),
        "{}",
        String::from_utf8_lossy(&fr0.stderr)
    );

    let m1_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
        &m1_v0113_exp,
        "V0113_EXPIRED_SECRET_1",
        true,
        Some(0),
        Some(10_000),
    ))?;
    mock.send_cmd(BurningMockCmd::AppendGroupMsgs(vec![m1_dto]))
        .await?;
    let w1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_watch.to_str().ok_or("hooks_watch")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &home_env,
    )
    .await?;
    assert!(w1.status.success());
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(Vec::new()))
        .await?;

    // Rewrite `m1_v0113_exp` to `v0.1.13` unclamped shape created 20 s ago (10 s past its 10 s
    // `expires_in_ms` cutoff), while both `retain_until_ms` (+885 s) and
    // `hgy_server_retain_until_ms` (+886 s) are ~15 min in the future!
    let t1 = now_unix_ms();
    rewrite_as_v0113(
        &m1_v0113_exp,
        t1.saturating_sub(20_000),
        t1.saturating_sub(15_000),
        t1.saturating_sub(15_000),
        t1.saturating_sub(15_000),
    )?;

    let fr1 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_spy.to_str().ok_or("hooks_spy")?,
            "--json",
            "feed",
            "read",
            "f1",
            "--limit",
            "2",
        ],
        &home_env,
    )
    .await?;
    assert!(
        fr1.status.success(),
        "{}",
        String::from_utf8_lossy(&fr1.stderr)
    );
    let fr1_json: Value = serde_json::from_slice(&fr1.stdout)?;
    assert_eq!(
        fr1_json["items"],
        json!([]),
        "expired v0.1.13 dar=0 row must never be emitted by feed read: {fr1_json}"
    );
    assert!(
        !spy_log.exists(),
        "expired v0.1.13 dar=0 row plaintext must never reach [post_decrypt] hook"
    );

    // 2. Same `v0.1.13` unclamped shape under +30 s inverse device skew: stays alive before real
    //    server cutoff, then vanishes past cutoff without calling `[post_decrypt]` or outputting!
    let t2_dev = now_unix_ms();
    let t2_srv = t2_dev.saturating_sub(30_000);
    mock.send_cmd(BurningMockCmd::SetServerClockMs(Some(t2_srv)))
        .await?;
    let m2_dto = fix.sender.encrypt_spec_at(
        &GroupMessageSpec::text(
            &m2_v0113_inv,
            "V0113_INV_SKEW_BOUNDARY_2",
            true,
            Some(0),
            Some(10_000),
        ),
        t2_srv,
    )?;
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(vec![m2_dto]))
        .await?;
    let w2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_watch.to_str().ok_or("hooks_watch")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &home_env,
    )
    .await?;
    assert!(w2.status.success());
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(Vec::new()))
        .await?;

    let t2_now = now_unix_ms();
    let t2_now_srv = t2_now.saturating_sub(30_000);
    // Receipt was 8.5 s ago, `created` was 8.5 s ago -> ~1.5 s remaining at `t2_now`, while
    // raw server timestamps are ~28.5 s behind device clock and ~15 m windows remain future.
    rewrite_as_v0113(
        &m2_v0113_inv,
        t2_now_srv.saturating_sub(8_500),
        t2_now_srv.saturating_sub(8_500),
        t2_now.saturating_sub(8_500),
        t2_now_srv.saturating_sub(8_500),
    )?;
    // Sleep 2 s so `reconstructed_hard_local_deadline_ms` elapses under DrainKeptTimersOnly.
    tokio::time::sleep(std::time::Duration::from_millis(2_000)).await;
    let fr2 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_spy.to_str().ok_or("hooks_spy")?,
            "--json",
            "feed",
            "read",
            "f1",
            "--limit",
            "2",
        ],
        &home_env,
    )
    .await?;
    assert!(
        fr2.status.success(),
        "{}",
        String::from_utf8_lossy(&fr2.stderr)
    );
    let fr2_json: Value = serde_json::from_slice(&fr2.stdout)?;
    assert_eq!(
        fr2_json["items"],
        json!([]),
        "expired inverse-skewed v0.1.13 row must never be emitted by feed read: {fr2_json}"
    );
    assert!(
        !spy_log.exists(),
        "expired inverse-skewed v0.1.13 row plaintext must never reach [post_decrypt] hook"
    );

    // 3. In-flight expiry across slow `[post_decrypt]` hook during `DrainKeptTimersOnly`:
    //    `reconstructed_hard_local_ms` is ~2 s ahead at launch and elapses during the 3 s hook,
    //    so post-hook output clamping drops `m3_v0113_inflight` unprinted rather than emitting it.
    let m3_dto = fix.sender.encrypt_spec(&GroupMessageSpec::text(
        &m3_v0113_inflight,
        "V0113_INFLIGHT_EXPIRY_3",
        true,
        Some(0),
        Some(10_000),
    ))?;
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(vec![m3_dto]))
        .await?;
    mock.send_cmd(BurningMockCmd::SetServerClockMs(None))
        .await?;
    let w3 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_watch.to_str().ok_or("hooks_watch")?,
            "watch",
            "--once",
            "--stdout",
        ],
        &home_env,
    )
    .await?;
    assert!(w3.status.success());
    mock.send_cmd(BurningMockCmd::SetGroupMsgs(Vec::new()))
        .await?;

    let t3 = now_unix_ms();
    // Created 7 s ago -> ~3 s remaining at `t3` (`reconstructed_local = t3 + 2_000` with 1 s Date slack).
    rewrite_as_v0113(
        &m3_v0113_inflight,
        t3.saturating_sub(7_000),
        t3.saturating_sub(7_000),
        t3.saturating_sub(7_000),
        t3.saturating_sub(7_000),
    )?;
    let fr3 = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            hooks_slow.to_str().ok_or("hooks_slow")?,
            "--json",
            "feed",
            "read",
            "f1",
            "--limit",
            "2",
        ],
        &home_env,
    )
    .await?;
    assert!(
        fr3.status.success(),
        "{}",
        String::from_utf8_lossy(&fr3.stderr)
    );
    let fr3_json: Value = serde_json::from_slice(&fr3.stdout)?;
    assert!(
        slow_log.exists(),
        "slow [post_decrypt] allow hook must actually execute before post-hook cutoff drops m3"
    );
    assert_eq!(
        fr3_json["items"],
        json!([]),
        "in-flight expired v0.1.13 row after slow hook must never reach feed output: {fr3_json}"
    );

    let gr_final = run_hgy(
        &dir,
        &mock.url,
        &ks_path,
        &pass_path,
        &["--json", "group", "read", &grp_id],
        &home_env,
    )
    .await?;
    assert!(gr_final.status.success());
    let gr_final_json: Value = serde_json::from_slice(&gr_final.stdout)?;
    assert_eq!(
        gr_final_json["messages"],
        json!([]),
        "all expired v0.1.13 rows must be permanently purged: {gr_final_json}"
    );

    // 4. Offline re-save (`server_now_ms = None`) on an unclamped v0.1.13 row clamps
    //    `hgy_server_retain_until_ms` alongside `retain_until_ms` so repeated calls never
    //    double-subtract the server overshoot, and `store_past_gen_unreadable_kept_message` marks
    //    `hgy_past_gen_unreadable`.
    {
        let m4_id = format_typed_id(IdKind::Event, 107_005);
        let m5_id = format_typed_id(IdKind::Event, 107_006);
        let t4 = now_unix_ms();
        let t4_srv = t4.saturating_sub(30_000);
        let m4_dto = fix.sender.encrypt_spec_at(
            &GroupMessageSpec::text(&m4_id, "V0113_IDEM_DEC_4", true, Some(0), Some(10_000)),
            t4_srv,
        )?;
        let m5_dto = fix.sender.encrypt_spec_at(
            &GroupMessageSpec::text(&m5_id, "V0113_IDEM_PG_5", true, Some(0), Some(10_000)),
            t4_srv,
        )?;
        let mls_path = resolve_mls_state_path(None, &ks_path);
        let lock =
            acquire_mls_state_lock(&mls_path).map_err(|e| std::io::Error::other(e.message))?;
        let loaded_ks = bba_cli::keystore::load_keystore(&ks_path, b"v0113-pass")
            .map_err(std::io::Error::other)?;
        let signer = loaded_ks
            .device_signer()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let origin = loaded_ks
            .trusted_origin_str()
            .ok_or("missing trusted_origin")?
            .to_string();
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            b"v0113-pass",
            &loaded_ks.agent_id.clone().ok_or("agent_id")?,
            &loaded_ks.device_id.clone().ok_or("device_id")?,
            &origin,
            &signer,
            t4,
            &lock,
        )
        .map_err(|e| std::io::Error::other(e.message))?;

        let insert_unclamped_v0113 = |state: &mut bba_cli::mls_state::LocalMlsStateV2,
                                      dto: &EncryptedGroupMessageViewDto|
         -> TestResult {
            state.record_pending_undecrypted_message_with_headroom_at_server_time(
                &grp_id,
                dto,
                t4,
                Some(t4_srv),
                0,
                0,
            );
            let row = state
                .pending_undecrypted_messages
                .get_mut(&grp_id)
                .and_then(|l| l.iter_mut().find(|r| r.msg_id == dto.msg_id))
                .ok_or("missing inserted row")?;
            row.retain_until_ms = t4.saturating_add(900_000);
            let mut dto_val: Value = serde_json::from_slice(&row.wire_dto_json)?;
            dto_val.as_object_mut().ok_or("expected object")?.insert(
                "hgy_server_retain_until_ms".into(),
                json!(t4_srv.saturating_add(901_000)),
            );
            row.wire_dto_json = serde_json::to_vec(&dto_val)?;
            Ok(())
        };

        insert_unclamped_v0113(&mut loaded.state, &m4_dto)?;
        insert_unclamped_v0113(&mut loaded.state, &m5_dto)?;

        for pass_num in 0..2 {
            loaded.state.store_decrypted_kept_message(
                &grp_id,
                &m4_dto,
                b"V0113_IDEM_DEC_4".to_vec(),
                None,
                true,
                t4,
                None,
            );
            loaded
                .state
                .store_past_gen_unreadable_kept_message(&grp_id, &m5_dto, t4, None);

            let row4 = loaded
                .state
                .pending_undecrypted_messages
                .get(&grp_id)
                .and_then(|l| l.iter().find(|r| r.msg_id == m4_id))
                .ok_or("m4 must survive offline re-save without double-subtraction")?;
            assert_eq!(
                row4.retain_until_ms,
                t4.saturating_add(9_000),
                "pass {pass_num}: m4 retain_until_ms"
            );
            assert_eq!(
                row4.kept_server_retain_until_ms(),
                Some(t4_srv.saturating_add(10_000)),
                "pass {pass_num}: m4 hgy_server_retain_until_ms must clamp atomically with retain_until_ms"
            );
            assert!(
                !bba_cli::mls_state::is_kept_pending_entry_expired(row4, Some(&m4_dto), t4, None),
                "pass {pass_num}: m4 must stay live until t4 + 9_000"
            );

            let row5 = loaded
                .state
                .pending_undecrypted_messages
                .get(&grp_id)
                .and_then(|l| l.iter().find(|r| r.msg_id == m5_id))
                .ok_or("m5 must survive offline past-gen save without double-subtraction")?;
            assert_eq!(
                row5.retain_until_ms,
                t4.saturating_add(9_000),
                "pass {pass_num}: m5 retain_until_ms"
            );
            assert_eq!(
                row5.kept_server_retain_until_ms(),
                Some(t4_srv.saturating_add(10_000)),
                "pass {pass_num}: m5 hgy_server_retain_until_ms"
            );
            assert!(
                bba_cli::mls_state::is_past_gen_unreadable_pending_entry(row5),
                "pass {pass_num}: m5 must be flagged hgy_past_gen_unreadable"
            );
        }
    }

    mock.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
