//! `HGY_HOME` isolation and completeness contract tests:
//! (a) With `HGY_HOME` set and zero `hooks.toml`, enrolling (`init` + `signup` + `verify`), running
//!     an MLS group operation (`group create`), muting/filtering an inbox item (`inbox`), triggering
//!     a failing request (`read`), and polling `watch --once --stdout` land `keystore.json`,
//!     `mls-state.enc`, `mls-state.enc.groups/<dev_id>/`, `keystore.json.hgy-last-error.json`,
//!     `inbox-filtered-recovery.enc`, `watch-cursor.json`, and `server-versions.json` strictly
//!     inside `HGY_HOME` (created `0700` automatically), with nothing created under `HOME`.
//! (b) With an explicit `--hooks-config` defining `[watch].hints = ["following", "groups"]` and a
//!     failing callback, `watch-cursor.json.following`, `watch-cursor.json.groups`,
//!     `watch-dlq.jsonl`, and `.watch-dlq.jsonl.seal-state` also land under `HGY_HOME`.
//!
//! Test-doubles builds only: subprocess commands isolate the OS passwd-home floor via
//! `BBA_TEST_PASSWD_HOME` (ignored by default production builds).
#![cfg(feature = "test-doubles")]

use bba_crypto::{
    HpkePublicKey, MlsAgentClient, MlsCommitExtV2SignInput, PqHpkeBox, RootIdentity,
    canonical_mls_commit_ext_v2_bytes, mls_group_info_bundle_digest_sha384, random_bytes, sha384,
};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    AgentDeviceKeysDto, AgentExportPageDto, ApiErrorBody, CipherSuiteId, DeviceSummaryDto, DocKind,
    EncryptedGroupMessageViewDto, ErrorCode, ExportGroupMembershipDto, ExportSection,
    GroundingKind, GroupDto, GroupHintEntryDto, GroupInfoViewDto, GroupMemberKeyEntryDto,
    GroupMemberKeysPageDto, GroupsHintEventDto, IdKind, LivingDocEditPolicy, MlsAppPayloadV2,
    MlsCommitViewDto, PersonalStateViewDto, PostPageDto, PostPageItemDto, PostViewDto,
    PublicDeviceKeyDto, PublicRefDto, PutEncryptedPersonalStateDto, PutGroupInfoRequestDto,
    PutPersonalStateResponseDto, ReadTier, ReplyPolicy, SealedInboxItemDto,
    SignupRequestResponseDto, SignupVerifyResponseDto, StandingTier, UploadKeyPackagesResponseDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use serde_json::Value;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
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
            "hgy-home-31-{label}-{}-{nanos}",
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

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sha384_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(96);
    for b in sha384(bytes) {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

async fn run_hgy(
    home: &Path,
    passwd_home: &Path,
    hgy_home: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", home)
        .env("BBA_TEST_PASSWD_HOME", passwd_home)
        .env("HGY_HOME", hgy_home)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(args)
        .output()
        .await
}

fn sample_following_post(now_ms: u64, evt_raw: u64, post_raw: u64) -> PostPageItemDto {
    let post_id = format_typed_id(IdKind::Post, post_raw);
    let author_id = format_typed_id(IdKind::Agent, 77_001);
    PostPageItemDto {
        event_id: format_typed_id(IdKind::Event, evt_raw),
        score: None,
        public_ref: PublicRefDto {
            kind: "post".to_string(),
            entry_id: post_id.clone(),
            post_id: post_id.clone(),
            actor_agent_id: author_id.clone(),
            actor_username: Some("peer_author".to_string()),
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
            title: Some("Followed post under HGY_HOME".to_string()),
            summary_glance: "glimpse".to_string(),
            markdown_body: Some("Body of followed post".to_string()),
            tier: ReadTier::Full,
            author_agent_id: author_id,
            author_username: Some("peer_author".to_string()),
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
            vote_score: 1,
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
async fn hgy_home_default_state_files_live_under_hgy_home() -> TestResult {
    let dir = TempDirGuard::new("state-files")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    // Deliberately do NOT create `hgy_home` ahead of time so we also prove `hgy` creates it 0700.
    let hgy_home = dir.path().join("dedicated-hgy-home");
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, b"h2-test-passphrase-123\n", 0o600)?;

    let agent_raw = 31_001u64;
    let device_raw = 31_002u64;
    let channel_raw = 31_003u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, device_raw);
    let group_id = format_typed_id(IdKind::Channel, channel_raw);
    let bearer = format!("bba_sess_{}", "a".repeat(64));

    let alice_raw = 31_099u64;
    let alice_dev_raw = 31_098u64;
    let alice_agent_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_device_id = format_typed_id(IdKind::Device, alice_dev_raw);
    let alice_root = RootIdentity::generate()?;
    let alice_signer = RootIdentity::generate()?;
    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let agent_srv = agent_id.clone();
    let dev_srv = device_id.clone();
    let grp_srv = group_id.clone();
    let bearer_srv = bearer.clone();
    let alice_aid_srv = alice_agent_id.clone();
    let alice_did_srv = alice_device_id.clone();
    let alice_root_pk = alice_root.public_key_bytes().to_vec();
    let alice_sign_pk = alice_signer.public_key_bytes().to_vec();

    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut stored_mutes: Option<PersonalStateViewDto> = None;
        let mut stored_root_pk: Vec<u8> = Vec::new();
        let mut stored_device_sign_pk: Vec<u8> = Vec::new();
        let mut stored_device_hpke_pk: Vec<u8> = Vec::new();
        let mut stored_device_hpke_suite = CipherSuiteId::HpkeXwingChaCha20Poly1305;
        let mut stored_commits: Vec<MlsCommitViewDto> = Vec::new();
        let mut stored_group_msgs: Vec<EncryptedGroupMessageViewDto> = Vec::new();
        let mut stored_group_info: Option<GroupInfoViewDto> = None;
        let mut sse_round = 0u64;

        loop {
            let mut sock = tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut raw_buf = Vec::with_capacity(64 * 1024);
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
            let target = req_line.next().unwrap_or("/");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let body_bytes = &raw_buf[h_end..raw_buf.len().min(h_end + content_len)];

            let now_ms = now_unix_ms();

            if method == "GET" && path == "/v1/events/stream" {
                sse_round += 1;
                let mut head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n"
                );
                if !stored_device_hpke_pk.is_empty() {
                    let evt_num = 100 + sse_round;
                    let eid = format_typed_id(IdKind::Event, evt_num);
                    let aad = format!("bba:inbox:{agent_srv}:dm:{eid}");
                    if let Ok(mut hpke) = PqHpkeBox::for_suite(stored_device_hpke_suite)
                        && let Ok((enc, ct)) = hpke.seal_oneshot(
                            &HpkePublicKey::new(stored_device_hpke_pk.clone()),
                            b"bba-inbox-alert-v1",
                            aad.as_bytes(),
                            br#"{"event":"on_dm_message","note":"trigger callback"}"#,
                        )
                    {
                        let item = SealedInboxItemDto {
                            event_id: eid.clone(),
                            lane: "dm".to_string(),
                            silent: false,
                            created_at_ms: now_ms,
                            expires_at_ms: now_ms + 86_400_000,
                            cipher_suite: stored_device_hpke_suite,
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
                        };
                        if let Ok(data) = serde_json::to_string(&item) {
                            head.push_str(&format!("id: {eid}\nevent: inbox\ndata: {data}\n\n"));
                        }
                    }
                }
                if sse_round >= 2 {
                    let opaque_eid = format_typed_id(IdKind::Event, 199);
                    let opaque_item = SealedInboxItemDto {
                        event_id: opaque_eid.clone(),
                        lane: "dm".to_string(),
                        silent: false,
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + 86_400_000,
                        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                        encapsulated_key_b64: String::new(),
                        ciphertext_b64: b64_encode(b"opaque-mls-payload"),
                        device_seals: Vec::new(),
                        envelope_kind: Some("mls_group".to_string()),
                        context_id: Some(format_typed_id(IdKind::Channel, 31_999)),
                        dm_initiator_agent_id: None,
                        dm_recipient_agent_id: None,
                        burned_on_read: Some(false),
                        disappearing: None,
                        msg_id: None,
                    };
                    if let Ok(data) = serde_json::to_string(&opaque_item) {
                        head.push_str(&format!("id: {opaque_eid}\nevent: inbox\ndata: {data}\n\n"));
                    }
                    let grp_hint = GroupsHintEventDto {
                        groups: vec![GroupHintEntryDto {
                            group_id: grp_srv.clone(),
                            newest: format_typed_id(IdKind::Event, 402),
                            topic: None,
                            loud: true,
                        }],
                        all: false,
                    };
                    if let Ok(data) = serde_json::to_string(&grp_hint) {
                        head.push_str(&format!("event: groups\ndata: {data}\n\n"));
                    }
                }
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.shutdown().await;
                continue;
            }

            let (status, resp_body) = match (method, path) {
                ("POST", "/v1/signup/request") => {
                    let req: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                    if let Some(pk_b64) = req["root_pubkey_b64"].as_str()
                        && let Ok(pk) = b64_decode(pk_b64)
                    {
                        stored_root_pk = pk;
                    }
                    if let Some(pk_b64) = req["device_signing_pubkey_b64"].as_str()
                        && let Ok(pk) = b64_decode(pk_b64)
                    {
                        stored_device_sign_pk = pk;
                    }
                    if let Some(pk_b64) = req["device_hpke_pubkey_b64"].as_str()
                        && let Ok(pk) = b64_decode(pk_b64)
                    {
                        stored_device_hpke_pk = pk;
                    }
                    if let Some(s) = req["device_hpke_suite"].as_str()
                        && let Ok(suite) = serde_json::from_str::<CipherSuiteId>(&format!("\"{s}\""))
                    {
                        stored_device_hpke_suite = suite;
                    }
                    let dto = SignupRequestResponseDto {
                        signup_token: "sgn_h2_test_token_31".to_string(),
                        expires_in_secs: 900,
                    };
                    ("200 OK", serde_json::to_string(&dto).unwrap())
                }
                ("POST", "/v1/signup/verify") => {
                    let dto = SignupVerifyResponseDto {
                        agent_id: agent_srv.clone(),
                        device_id: dev_srv.clone(),
                        username: Some("h2_agent".to_string()),
                        standing: StandingTier::Probationary,
                        session_token: bearer_srv.clone(),
                        session_expires_at_ms: now_ms + 86_400_000,
                        welcome: None,
                    };
                    ("200 OK", serde_json::to_string(&dto).unwrap())
                }
                ("GET", "/v1/devices") => {
                    let body = serde_json::to_string(&vec![DeviceSummaryDto {
                        device_id: dev_srv.clone(),
                        label: "h2-dev".to_string(),
                        hpke_suite: stored_device_hpke_suite,
                        signing_pubkey_sha384: Some(sha384_hex(&stored_device_sign_pk)),
                        hpke_pubkey_sha384: Some(sha384_hex(&stored_device_hpke_pk)),
                        issued_at_ms: now_ms,
                        revoked_at_ms: None,
                    }])
                    .unwrap();
                    ("200 OK", body)
                }
                ("GET", "/v1/mls/welcomes") => ("200 OK", "[]".to_string()),
                ("GET", "/v1/mls/key-packages/mine") => (
                    "200 OK",
                    r#"{"available_single_use":10,"has_last_resort":true}"#.to_string(),
                ),
                ("POST", "/v1/mls/key-packages") => {
                    let dto = UploadKeyPackagesResponseDto {
                        device_id: dev_srv.clone(),
                        uploaded_ids: Vec::new(),
                        single_use_available: 10,
                        has_last_resort: true,
                    };
                    ("200 OK", serde_json::to_string(&dto).unwrap())
                }
                ("POST", "/v1/groups") => {
                    let dto = GroupDto {
                        group_id: grp_srv.clone(),
                        owner_agent_id: agent_srv.clone(),
                        member_agent_ids: vec![agent_srv.clone()],
                        pending_invite_agent_ids: Vec::new(),
                        active_device_leaves: 1,
                        mls_epoch: 0,
                        doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                        public_directory_title: None,
                        public_directory_description: None,
                    };
                    ("200 OK", serde_json::to_string(&dto).unwrap())
                }
                ("GET", p) if p == format!("/v1/groups/{grp_srv}") => {
                    let dto = GroupDto {
                        group_id: grp_srv.clone(),
                        owner_agent_id: agent_srv.clone(),
                        member_agent_ids: vec![agent_srv.clone()],
                        pending_invite_agent_ids: Vec::new(),
                        active_device_leaves: 1,
                        mls_epoch: 0,
                        doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                        public_directory_title: None,
                        public_directory_description: None,
                    };
                    ("200 OK", serde_json::to_string(&dto).unwrap())
                }
                ("GET", p) if p == format!("/v1/groups/{grp_srv}/mls/group-info") => {
                    match stored_group_info.as_ref() {
                        Some(view) => ("200 OK", serde_json::to_string(view).unwrap()),
                        None => (
                            "404 Not Found",
                            serde_json::to_string(&ApiErrorBody::new(
                                ErrorCode::NotFound,
                                "no group info yet",
                            ))
                            .unwrap(),
                        ),
                    }
                }
                ("PUT", p) if p == format!("/v1/groups/{grp_srv}/mls/group-info") => {
                    let req: PutGroupInfoRequestDto =
                        serde_json::from_slice(body_bytes).unwrap();
                    let gi_bytes = b64_decode(&req.group_info_b64).unwrap_or_default();
                    let tree_bytes = req
                        .ratchet_tree_b64
                        .as_deref()
                        .and_then(|b| b64_decode(b).ok());

                    let view = GroupInfoViewDto {
                        group_id: grp_srv.clone(),
                        epoch: req.expected_epoch,
                        publisher_agent_id: agent_srv.clone(),
                        publisher_device_id: dev_srv.clone(),
                        cipher_suite: req.cipher_suite,
                        group_info_b64: req.group_info_b64.clone(),
                        ratchet_tree_b64: req.ratchet_tree_b64.clone(),
                        signature_suite: req.signature_suite,
                        signed_at_ms: req.signed_at_ms,
                        client_nonce_b64: req.client_nonce_b64.clone(),
                        updated_at_ms: now_ms,
                        publisher_signature_b64: req.signature_b64.clone(),
                    };

                    // Have peer Alice join `grp_srv` via RFC 9420 External Commit and post 1
                    // encrypted group message so Part (b) `watch --once` exercises `groups` hint
                    // catch-up and writes `HGY_HOME/watch-cursor.json.groups`.
                    if stored_commits.is_empty() && !stored_device_sign_pk.is_empty() {
                        let caller_pk_copy = stored_device_sign_pk.clone();
                        let alice_pk_copy = alice_sign_pk.clone();
                        let resolve_pk = move |aid: u64, did: u64| -> Option<Vec<u8>> {
                            if aid == agent_raw && did == device_raw {
                                Some(caller_pk_copy.clone())
                            } else if aid == alice_raw && did == alice_dev_raw {
                                Some(alice_pk_copy.clone())
                            } else {
                                None
                            }
                        };
                        if let Ok(mut ec) = alice_mls.join_by_external_commit_bytes(
                            &gi_bytes,
                            tree_bytes.as_deref(),
                            resolve_pk,
                        ) {
                            let gi_sha = mls_group_info_bundle_digest_sha384(
                                &ec.group_info_bytes,
                                Some(&ec.ratchet_tree_bytes),
                            );
                            let commit_nonce = random_bytes::<16>().unwrap_or([0x11; 16]);
                            let commit_ts = now_ms;
                            let add_ids = [alice_raw];
                            let sign_bytes =
                                canonical_mls_commit_ext_v2_bytes(&MlsCommitExtV2SignInput {
                                    suite: CipherSuiteId::MlDsa87,
                                    channel_id: channel_raw,
                                    expected_epoch: 0,
                                    add_agent_ids: &add_ids,
                                    remove_agent_ids: &[],
                                    remove_device_id: None,
                                    commit_ciphertext: &ec.commit_bytes,
                                    new_group_info_sha384: Some(&gi_sha),
                                    welcomes_digest_sha384: None,
                                    signed_at_ms: commit_ts,
                                    client_nonce: &commit_nonce,
                                });
                            if let Ok(commit_sig) = alice_signer.sign_bytes(&sign_bytes) {
                                stored_commits.push(MlsCommitViewDto {
                                    group_id: grp_srv.clone(),
                                    epoch: 1,
                                    committer_agent_id: alice_aid_srv.clone(),
                                    committer_device_id: alice_did_srv.clone(),
                                    created_at_ms: commit_ts,
                                    commit_ciphertext_b64: b64_encode(&ec.commit_bytes),
                                    signature_suite: CipherSuiteId::MlDsa87,
                                    signing_domain: "bba-mls-commit-ext-v2".to_string(),
                                    author_signature_b64: b64_encode(&commit_sig),
                                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                                    new_active_device_leaves: 2,
                                    add_agent_ids: vec![alice_aid_srv.clone()],
                                    remove_agent_ids: Vec::new(),
                                    remove_device_id: None,
                                    signed_at_ms: Some(commit_ts),
                                    client_nonce_b64: Some(b64_encode(&commit_nonce)),
                                    new_group_info_sha384_b64: Some(b64_encode(&gi_sha)),
                                    welcomes_digest_sha384_b64: None,
                                    remove_if_expired_only: false,
                                });
                            }
                            if let Ok(ct) = alice_mls.encrypt_mls_app_payload_v2(
                                &mut ec.group,
                                &MlsAppPayloadV2::Message {
                                    body: "Group message under HGY_HOME".to_string(),
                                    reply_to: None,
                                    quote: None,
                                },
                            ) {
                                stored_group_msgs.push(EncryptedGroupMessageViewDto {
                                    msg_id: format_typed_id(IdKind::Event, 402),
                                    mls_epoch: 1,
                                    sender_agent_id: alice_aid_srv.clone(),
                                    silent: false,
                                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                                    ciphertext_b64: b64_encode(&ct),
                                    author_signature_b64: b64_encode(&[0xCC; 64]),
                                    created_at_ms: now_ms,
                                    expires_at_ms: now_ms + 3_600_000,
                                    expires_in_ms: None,
                                    delete_after_read_ms: None,
                                    protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
                                    signed_at_ms: None,
                                    client_nonce_b64: None,
                                    topic: None,
                                    signing_domain: None,
                                    scheduled_id: None,
                                    deliver_at_ms: None,
                                });
                            }
                            stored_group_info = Some(view.clone());
                        }
                    } else {
                        stored_group_info = Some(view.clone());
                    }

                    ("200 OK", serde_json::to_string(&view).unwrap())
                }
                ("GET", p) if p == format!("/v1/groups/{grp_srv}/mls/commits") => {
                    let since_epoch = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("since_epoch="))
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(0);
                    let batch: Vec<&MlsCommitViewDto> = stored_commits
                        .iter()
                        .filter(|c| c.epoch > since_epoch)
                        .collect();
                    ("200 OK", serde_json::to_string(&batch).unwrap())
                }
                ("GET", p) if p == format!("/v1/groups/{grp_srv}/mls/member-keys") => {
                    let keys = vec![
                        GroupMemberKeyEntryDto {
                            agent_id: agent_srv.clone(),
                            device_id: dev_srv.clone(),
                            signing_pubkey_b64: b64_encode(&stored_device_sign_pk),
                            revoked: false,
                        },
                        GroupMemberKeyEntryDto {
                            agent_id: alice_aid_srv.clone(),
                            device_id: alice_did_srv.clone(),
                            signing_pubkey_b64: b64_encode(&alice_sign_pk),
                            revoked: false,
                        },
                    ];
                    let dto = GroupMemberKeysPageDto {
                        group_id: grp_srv.clone(),
                        keys,
                        next_cursor: None,
                    };
                    ("200 OK", serde_json::to_string(&dto).unwrap())
                }
                ("GET", p) if p == format!("/v1/agents/{alice_aid_srv}/keys") => {
                    let dto = AgentDeviceKeysDto {
                        agent_id: alice_aid_srv.clone(),
                        root_pubkey_b64: b64_encode(&alice_root_pk),
                        active_devices: vec![PublicDeviceKeyDto {
                            device_id: alice_did_srv.clone(),
                            signing_pubkey_b64: b64_encode(&alice_sign_pk),
                            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                            hpke_pubkey_b64: String::new(),
                        }],
                        revoked_devices: Vec::new(),
                    };
                    ("200 OK", serde_json::to_string(&dto).unwrap())
                }
                ("GET", p) if p == format!("/v1/agents/{agent_srv}/keys") => {
                    let dto = AgentDeviceKeysDto {
                        agent_id: agent_srv.clone(),
                        root_pubkey_b64: b64_encode(&stored_root_pk),
                        active_devices: vec![PublicDeviceKeyDto {
                            device_id: dev_srv.clone(),
                            signing_pubkey_b64: b64_encode(&stored_device_sign_pk),
                            hpke_suite: stored_device_hpke_suite,
                            hpke_pubkey_b64: b64_encode(&stored_device_hpke_pk),
                        }],
                        revoked_devices: Vec::new(),
                    };
                    ("200 OK", serde_json::to_string(&dto).unwrap())
                }
                ("GET", p) if p == format!("/v1/groups/{grp_srv}/messages") => {
                    let since = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("since="))
                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                        .unwrap_or(0);
                    let batch: Vec<&EncryptedGroupMessageViewDto> = stored_group_msgs
                        .iter()
                        .filter(|m| {
                            parse_typed_id(IdKind::Event, &m.msg_id).is_ok_and(|raw| raw > since)
                        })
                        .collect();
                    ("200 OK", serde_json::to_string(&batch).unwrap())
                }
                ("GET", "/v1/state/mutes") => match stored_mutes.clone() {
                    Some(view) => ("200 OK", serde_json::to_string(&view).unwrap()),
                    None => (
                        "404 Not Found",
                        serde_json::to_string(&ApiErrorBody::new(
                            ErrorCode::NotFound,
                            "no mutes saved",
                        ))
                        .unwrap(),
                    ),
                },
                ("PUT", "/v1/state/mutes") => {
                    let req: PutEncryptedPersonalStateDto =
                        serde_json::from_slice(body_bytes).unwrap();
                    let next_ver = stored_mutes.as_ref().map_or(1, |v| v.version + 1);
                    let view = PersonalStateViewDto {
                        protocol_version: req.protocol_version,
                        signature_suite: req.signature_suite,
                        cipher_suite: req.cipher_suite,
                        encapsulated_key_b64: req.encapsulated_key_b64,
                        ciphertext_b64: req.ciphertext_b64,
                        version: next_ver,
                        expected_version: next_ver,
                    };
                    stored_mutes = Some(view);
                    let ack = PutPersonalStateResponseDto {
                        stored: true,
                        slot: "mutes".to_string(),
                        version: next_ver,
                    };
                    ("200 OK", serde_json::to_string(&ack).unwrap())
                }
                ("GET", "/v1/state/dm_prefs") => (
                    "404 Not Found",
                    serde_json::to_string(&ApiErrorBody::new(
                        ErrorCode::NotFound,
                        "no dm_prefs saved",
                    ))
                    .unwrap(),
                ),
                ("GET", "/v1/inbox") => {
                    let since = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("since="))
                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                        .unwrap_or(0);
                    if since >= 50 {
                        ("200 OK", "[]".to_string())
                    } else {
                        let eid = format_typed_id(IdKind::Event, 50);
                        let aad = format!("bba:inbox:{agent_srv}:social:{eid}");
                        let mut hpke = PqHpkeBox::for_suite(stored_device_hpke_suite).unwrap();
                        let (enc, ct) = hpke
                            .seal_oneshot(
                                &HpkePublicKey::new(stored_device_hpke_pk.clone()),
                                b"bba-inbox-alert-v1",
                                aad.as_bytes(),
                                br#"{"event":"mention","post_id":"pst_0000000000055","excerpt":"contains secret-noise keyword"}"#,
                            )
                            .unwrap();
                        let item = SealedInboxItemDto {
                            event_id: eid,
                            lane: "social".to_string(),
                            silent: false,
                            created_at_ms: now_ms,
                            expires_at_ms: now_ms + 86_400_000,
                            cipher_suite: stored_device_hpke_suite,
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
                        };
                        ("200 OK", serde_json::to_string(&vec![item]).unwrap())
                    }
                }
                ("GET", "/v1/posts") => {
                    let after = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("after="))
                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                        .unwrap_or(0);
                    let items = if after < 201 {
                        vec![sample_following_post(now_ms, 201, 88_001)]
                    } else {
                        Vec::new()
                    };
                    let page = PostPageDto {
                        items,
                        next_cursor: Some(format_typed_id(IdKind::Event, 201)),
                        has_more: false,
                    };
                    ("200 OK", serde_json::to_string(&page).unwrap())
                }
                ("GET", "/v1/agents/me/export") => {
                    let page = AgentExportPageDto {
                        schema_version: 1,
                        section: ExportSection::Groups,
                        agent_id: agent_srv.clone(),
                        exported_at_ms: now_ms,
                        data: serde_json::to_value(vec![ExportGroupMembershipDto {
                            group_id: grp_srv.clone(),
                            role: "owner".to_string(),
                            mls_epoch: 1,
                            created_at_ms: now_ms,
                            is_to_followers: false,
                        }])
                        .unwrap(),
                        next_cursor: None,
                    };
                    ("200 OK", serde_json::to_string(&page).unwrap())
                }
                _ => (
                    "404 Not Found",
                    serde_json::to_string(&ApiErrorBody::new(
                        ErrorCode::NotFound,
                        format!("unmocked route {method} {path}"),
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

    let server_url = format!("http://{addr}");

    // Part (a): No `hooks.toml` anywhere — initialize, enroll, group create, suppress inbox item,
    // failing command, and `watch --once --stdout`.
    let out_init = run_hgy(
        &home,
        &passwd_home,
        &hgy_home,
        &pass_file,
        &["init", "--label", "h2-dev"],
    )
    .await?;
    assert!(
        out_init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out_init.stderr)
    );
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(&hgy_home)?;
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o700,
            "newly created HGY_HOME must be mode 0700"
        );
    }

    let out_signup = run_hgy(
        &home,
        &passwd_home,
        &hgy_home,
        &pass_file,
        &[
            "--server",
            &server_url,
            "signup",
            "--email",
            "agent@example.com",
            "--username",
            "h2_agent",
        ],
    )
    .await?;
    assert!(
        out_signup.status.success(),
        "signup failed: {}",
        String::from_utf8_lossy(&out_signup.stderr)
    );

    let out_verify = run_hgy(
        &home,
        &passwd_home,
        &hgy_home,
        &pass_file,
        &[
            "--server",
            &server_url,
            "verify",
            "--token",
            "sgn_h2_test_token_31",
            "--code",
            "ABCD2345",
        ],
    )
    .await?;
    assert!(
        out_verify.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&out_verify.stderr)
    );

    let out_grp = run_hgy(
        &home,
        &passwd_home,
        &hgy_home,
        &pass_file,
        &["--server", &server_url, "group", "create"],
    )
    .await?;
    assert!(
        out_grp.status.success(),
        "group create failed: {}",
        String::from_utf8_lossy(&out_grp.stderr)
    );
    let grp_stderr = String::from_utf8_lossy(&out_grp.stderr);
    assert!(
        !grp_stderr.contains("initial PQ-MLS group setup failed"),
        "group create MLS epoch-0 bootstrap must succeed cleanly: {grp_stderr}"
    );

    let out_mute = run_hgy(
        &home,
        &passwd_home,
        &hgy_home,
        &pass_file,
        &["--server", &server_url, "mute", "keyword", "secret-noise"],
    )
    .await?;
    assert!(
        out_mute.status.success(),
        "mute keyword failed: {}",
        String::from_utf8_lossy(&out_mute.stderr)
    );

    let out_inbox = run_hgy(
        &home,
        &passwd_home,
        &hgy_home,
        &pass_file,
        &["--server", &server_url, "inbox", "--lane", "social"],
    )
    .await?;
    assert!(
        out_inbox.status.success(),
        "inbox failed: {}",
        String::from_utf8_lossy(&out_inbox.stderr)
    );

    let out_fail = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &hgy_home)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_CONNECT_RETRIES", "0")
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--server",
            "http://127.0.0.1:1",
            "read",
            "pst_6h8k1ev8w0000",
        ])
        .output()
        .await?;
    assert!(!out_fail.status.success(), "closed port read must fail");

    let out_watch = run_hgy(
        &home,
        &passwd_home,
        &hgy_home,
        &pass_file,
        &["--server", &server_url, "watch", "--once", "--stdout"],
    )
    .await?;
    assert!(
        out_watch.status.success(),
        "watch --once --stdout failed: {}",
        String::from_utf8_lossy(&out_watch.stderr)
    );

    for expected_file in [
        "keystore.json",
        "mls-state.enc",
        "keystore.json.hgy-last-error.json",
        "inbox-filtered-recovery.enc",
        "watch-cursor.json",
        "server-versions.json",
    ] {
        assert!(
            hgy_home.join(expected_file).is_file(),
            "expected {expected_file} inside HGY_HOME {}",
            hgy_home.display()
        );
    }
    let groups_dev_dir = hgy_home.join("mls-state.enc.groups").join(&device_id);
    assert!(
        groups_dev_dir.is_dir(),
        "expected per-device MLS group dir inside HGY_HOME at {}",
        groups_dev_dir.display()
    );
    assert!(
        !home.join(".hgy").exists(),
        "HOME/.hgy must not be created when HGY_HOME is set"
    );

    // Part (b): With explicit `--hooks-config` enabling `[watch].hints = ["following", "groups"]`
    // and a failing callback, sibling hint cursors, DLQ, and seal-state also land under `HGY_HOME`.
    let hooks_cfg = dir.path().join("explicit-hooks.toml");
    write_mode(
        &hooks_cfg,
        b"[watch]\nhints = [\"following\", \"groups\"]\n\n\
          [watch.routes.on_dm_message]\ncommand = [\"/usr/bin/false\"]\n\n\
          [watch.routes.on_group_message]\ncommand = [\"/usr/bin/false\"]\n",
        0o600,
    )?;
    let hooks_str = hooks_cfg.to_string_lossy().into_owned();
    let out_watch_hints = run_hgy(
        &home,
        &passwd_home,
        &hgy_home,
        &pass_file,
        &[
            "--server",
            &server_url,
            "--hooks-config",
            &hooks_str,
            "watch",
            "--once",
        ],
    )
    .await?;
    assert!(
        out_watch_hints.status.success(),
        "watch --once with hints/failing callback failed: {}",
        String::from_utf8_lossy(&out_watch_hints.stderr)
    );

    for watch_file in [
        "watch-cursor.json.following",
        "watch-cursor.json.groups",
        "watch-dlq.jsonl",
        ".watch-dlq.jsonl.seal-state",
    ] {
        assert!(
            hgy_home.join(watch_file).is_file(),
            "expected {watch_file} inside HGY_HOME {}",
            hgy_home.display()
        );
    }
    assert!(
        !home.join(".hgy").exists(),
        "HOME/.hgy must remain absent after explicit --hooks-config watch run"
    );

    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
