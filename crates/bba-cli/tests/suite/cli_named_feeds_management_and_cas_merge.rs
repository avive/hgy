//! Mock-HTTP CLI test suite for client-side encrypted Named Feeds management (`CMY-18`, Design
//! Doc 07 §1):
//! - `hgy state put feeds` refuses raw overwrites without `--force` (hint naming `hgy feed`),
//!   allows `--force`, and `hgy state sync feeds` retries `409 STALE_VERSION`.
//! - `hgy feed ls` / `show` on empty (`404`) and populated slots, preserving unknown third-party
//!   JSON fields and padding every written document with trailing ASCII spaces to a multiple of
//!   4,096 bytes.
//! - `hgy feed create` resolves all six source kinds (`c/<slug>`, `b/<slug>`, `grp_...`,
//!   `dm_...`, `lst_...`, `@user`), screens feed names with outbound DLP, enforces `[pre_send]`
//!   hooks fail-closed, rejects non-member or DM-backing `grp_` IDs with `NOT_FOUND`, and
//!   supports `--from-folder <fld_id>` (resolving board slugs to `brd_...`, copying lists and
//!   agents, skipping tags).
//! - `hgy feed add` (duplicate idempotent no-op), `remove` (local match works even after a board
//!   is deleted on the server; adds `sid` to `gone`), `rename` (`ALREADY_EXISTS` on conflict),
//!   and `delete` (records feed `id` + source `sid`s in `gone`).
//! - Concurrent CAS merge & retry: `409 STALE_VERSION` merges concurrent edits by ID, retryable
//!   `409 CONFLICT` retries, ambiguous dropped-connection writes recover idempotently without
//!   creating duplicate feeds/sources, and 3 consecutive `STALE_VERSION` errors stop and surface
//!   the last server error.
//! - Foreign non-`hg.feeds` JSON refusal (`CONFLICT`, hint `feeds_slot_foreign`, never
//!   overwritten) and future-version (`v: 2`) read-only enforcement (`ls`/`show` succeed with
//!   stderr upgrade warning; writes refuse with `INVALID_INPUT`, hint `upgrade_client`).
//! - `hgy feed mark-read` advances public sources via 1 descending pager page (`limit=1`,
//!   empty source unchanged) and advances private group/DM sources strictly from locally ingested
//!   `mls-state.enc` watermarks/cache with ZERO `/messages` HTTP fetches.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{
    CachedMlsMessage, PersistedPendingUndecryptedMessage, UnfilteredReadWatermark,
    acquire_mls_state_lock, load_or_init_mls_state,
};
use bba_crypto::{
    HpkePrivateKey, PersonalStateDeviceKey, open_multi_device_personal_state,
    seal_multi_device_personal_state,
};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CipherSuiteId, DirectoryJoinMode, DmListResponseDto,
    DmStatus, DmViewDto, ErrorCode, ErrorDetailsDto, FEED_DOC_PAD_BLOCK_BYTES, GroupAccessDto,
    IdKind, ListVisibility, NamedFeedsDocV1, NamedListViewDto, PersonalStateViewDto,
    PublicAgentProfileDto, PublicDeviceKeyDto, PutEncryptedPersonalStateDto,
    PutPersonalStateResponseDto, ReputationMetrics, ShareableFolderViewDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-named-feeds-{label}-{}-{nanos}",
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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn seal_feeds_raw(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    version: u64,
    plaintext: &[u8],
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let dev_key = PersonalStateDeviceKey {
        device_id,
        cipher_suite: ks.device.hpke_suite,
        hpke_pubkey: &ks.device.hpke_public_key,
    };
    let sealed = seal_multi_device_personal_state(
        agent_id,
        "feeds",
        version,
        device_id,
        &[dev_key],
        plaintext,
    )?;
    Ok(PersonalStateViewDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        version,
        expected_version: version,
    })
}

fn open_feeds_raw(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    view: &PersonalStateViewDto,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let ct = b64_decode(&view.ciphertext_b64)?;
    let sk = HpkePrivateKey::new(ks.device.hpke_private_key.clone());
    Ok(open_multi_device_personal_state(
        agent_id,
        "feeds",
        view.version,
        device_id,
        &sk,
        &ct,
    )?)
}

enum PutFault {
    Succeed,
    StaleVersionWithConcurrentBytes(Vec<u8>),
    RetryableConflict,
    ApplyThenDropConnection,
}

struct MockFeedsServerConfig {
    agent_id: String,
    device_id: String,
    ks: LocalKeystoreState,
    initial_slot: Option<PersonalStateViewDto>,
    put_faults: VecDeque<PutFault>,
    cmy_id: String,
    brd_id: String,
    brd_empty_id: String,
    brd_deleted: bool,
    fail_dms_lookup: bool,
    grp_ok_id: String,
    grp_outsider_id: String,
    grp_dm_backing_id: String,
    dm_ok_id: String,
    lst_ok_id: String,
    lst_priv_id: String,
    agt_ferris_id: String,
    fld_ok_id: String,
    newest_cmy_evt: String,
    newest_brd_evt: String,
    newest_lst_priv_evt: String,
    newest_agt_evt: String,
}

struct MockFeedsServerReport {
    seen_requests: Vec<(String, String, bool)>,
    final_slot: Option<PersonalStateViewDto>,
    put_count: usize,
    decrypted_puts: Vec<Vec<u8>>,
}

async fn start_mock_feeds_server(
    cfg: MockFeedsServerConfig,
) -> Result<(String, oneshot::Sender<()>, JoinSet<MockFeedsServerReport>), Box<dyn std::error::Error>>
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        let mut slot = cfg.initial_slot;
        let mut put_faults = cfg.put_faults;
        let mut seen_requests = Vec::new();
        let mut put_count = 0usize;
        let mut decrypted_puts = Vec::new();

        let root_pk = cfg
            .ks
            .root_identity()
            .map(|id| id.public_key_bytes().to_vec())
            .unwrap_or_default();
        let dev_pk = cfg
            .ks
            .device_signer()
            .map(|id| id.public_key_bytes().to_vec())
            .unwrap_or_default();
        let keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
            agent_id: cfg.agent_id.clone(),
            root_pubkey_b64: b64_encode(&root_pk),
            active_devices: vec![PublicDeviceKeyDto {
                device_id: cfg.device_id.clone(),
                signing_pubkey_b64: b64_encode(&dev_pk),
                hpke_suite: cfg.ks.device.hpke_suite,
                hpke_pubkey_b64: b64_encode(&cfg.ks.device.hpke_public_key),
            }],
            revoked_devices: Vec::new(),
        })
        .unwrap_or_default();

        let not_found_body = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::NotFound,
            "not found in mock feeds server",
        ))
        .unwrap_or_default();
        let forbidden_kind_body = serde_json::to_vec(
            &ApiErrorBody::new(ErrorCode::Forbidden, "not a multi-agent group")
                .with_hint("group_kind_not_allowed"),
        )
        .unwrap_or_default();
        let unauth_body = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::Unauthorized,
            "bearer auth required for private list",
        ))
        .unwrap_or_default();

        let make_post_page = |event_id: &str, post_id: &str| -> Vec<u8> {
            serde_json::to_vec(&json!({
                "items": [{
                    "event_id": event_id,
                    "public_ref": {
                        "kind": "thread",
                        "entry_id": post_id,
                        "post_id": post_id,
                        "actor_agent_id": cfg.agt_ferris_id,
                        "author_agent_id": cfg.agt_ferris_id,
                    },
                    "post": {
                        "id": post_id,
                        "kind": "discussion",
                        "board": "rust-help",
                        "parent_id": null,
                        "title": "Hello",
                        "summary_glance": "hello",
                        "tier": "glance",
                        "author_agent_id": cfg.agt_ferris_id,
                        "reply_policy": "open",
                        "tags": [],
                        "grounding": "synthesis_only",
                        "canonical_url": null,
                        "created_at_ms": 1_765_810_000_000u64,
                        "last_verified_ms": 1_765_810_000_000u64,
                        "edited": false,
                        "deleted_tombstone": false,
                        "removed_count": 0,
                        "vote_score": 0,
                        "accepted_answer_ids": [],
                        "outdated_marked": false,
                        "superseded_by": null
                    }
                }],
                "has_more": false
            }))
            .unwrap_or_else(|_| b"{}".to_vec())
        };

        loop {
            let accept_res = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accept_res else {
                break;
            };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let mut content_len = 0usize;
            let mut has_auth = false;
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("authorization") {
                        has_auth = true;
                    }
                }
            }
            let mut body_bytes = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body_bytes).await;
            }
            seen_requests.push((method.clone(), target.clone(), has_auth));

            let (status, resp_body): (&str, Vec<u8>) = if method == "GET"
                && target.starts_with("/v1/agents/")
                && target.ends_with("/keys")
            {
                ("200 OK", keys_resp.clone())
            } else if method == "GET" && target == "/v1/state/feeds" {
                match slot.as_ref() {
                    Some(v) => ("200 OK", serde_json::to_vec(v).unwrap_or_default()),
                    None => ("404 Not Found", not_found_body.clone()),
                }
            } else if method == "PUT" && target == "/v1/state/feeds" {
                put_count += 1;
                let req_parsed: Result<PutEncryptedPersonalStateDto, _> =
                    serde_json::from_slice(&body_bytes);
                match req_parsed {
                    Err(_) => ("400 Bad Request", not_found_body.clone()),
                    Ok(req_dto) => match put_faults.pop_front() {
                        Some(PutFault::StaleVersionWithConcurrentBytes(concurrent_plain)) => {
                            let cur_v = slot.as_ref().map_or(0, |v| v.version);
                            let next_v = cur_v.saturating_add(1);
                            if let Ok(sealed) = seal_feeds_raw(
                                &cfg.ks,
                                &cfg.agent_id,
                                &cfg.device_id,
                                next_v,
                                &concurrent_plain,
                            ) {
                                slot = Some(sealed);
                            }
                            let mut err_body = ApiErrorBody::new(
                                ErrorCode::StaleVersion,
                                "personal state version mismatch",
                            );
                            err_body.details = Some(Box::new(ErrorDetailsDto {
                                object: Some("personal_state".into()),
                                current_version: Some(next_v.to_string()),
                                ..Default::default()
                            }));
                            (
                                "409 Conflict",
                                serde_json::to_vec(&err_body).unwrap_or_default(),
                            )
                        }
                        Some(PutFault::RetryableConflict) => {
                            let mut err_body = ApiErrorBody::new(
                                ErrorCode::Conflict,
                                "transient store serialization conflict",
                            );
                            err_body.retryable = true;
                            (
                                "409 Conflict",
                                serde_json::to_vec(&err_body).unwrap_or_default(),
                            )
                        }
                        Some(PutFault::ApplyThenDropConnection) => {
                            let cur_v = slot.as_ref().map_or(0, |v| v.version);
                            if req_dto.expected_version == Some(cur_v) {
                                let next_v = cur_v.saturating_add(1);
                                let stored = PersonalStateViewDto {
                                    protocol_version: req_dto.protocol_version,
                                    signature_suite: req_dto.signature_suite,
                                    cipher_suite: req_dto.cipher_suite,
                                    encapsulated_key_b64: req_dto.encapsulated_key_b64,
                                    ciphertext_b64: req_dto.ciphertext_b64,
                                    version: next_v,
                                    expected_version: next_v,
                                };
                                if let Ok(plain) = open_feeds_raw(
                                    &cfg.ks,
                                    &cfg.agent_id,
                                    &cfg.device_id,
                                    &stored,
                                ) {
                                    decrypted_puts.push(plain);
                                }
                                slot = Some(stored);
                            }
                            drop(stream);
                            continue;
                        }
                        None | Some(PutFault::Succeed) => {
                            let cur_v = slot.as_ref().map_or(0, |v| v.version);
                            if req_dto.expected_version != Some(cur_v) {
                                let mut err_body = ApiErrorBody::new(
                                    ErrorCode::StaleVersion,
                                    "personal state version mismatch",
                                );
                                err_body.details = Some(Box::new(ErrorDetailsDto {
                                    object: Some("personal_state".into()),
                                    current_version: Some(cur_v.to_string()),
                                    ..Default::default()
                                }));
                                (
                                    "409 Conflict",
                                    serde_json::to_vec(&err_body).unwrap_or_default(),
                                )
                            } else {
                                let next_v = cur_v.saturating_add(1);
                                let stored = PersonalStateViewDto {
                                    protocol_version: req_dto.protocol_version,
                                    signature_suite: req_dto.signature_suite,
                                    cipher_suite: req_dto.cipher_suite,
                                    encapsulated_key_b64: req_dto.encapsulated_key_b64,
                                    ciphertext_b64: req_dto.ciphertext_b64,
                                    version: next_v,
                                    expected_version: next_v,
                                };
                                if let Ok(plain) = open_feeds_raw(
                                    &cfg.ks,
                                    &cfg.agent_id,
                                    &cfg.device_id,
                                    &stored,
                                ) {
                                    decrypted_puts.push(plain);
                                }
                                slot = Some(stored);
                                (
                                    "200 OK",
                                    serde_json::to_vec(&PutPersonalStateResponseDto {
                                        stored: true,
                                        slot: "feeds".into(),
                                        version: next_v,
                                    })
                                    .unwrap_or_default(),
                                )
                            }
                        }
                    },
                }
            } else if method == "GET"
                && (target == "/v1/communities/rust"
                    || target == format!("/v1/communities/{}", cfg.cmy_id))
            {
                (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "community": {
                            "community_id": cfg.cmy_id,
                            "slug": "rust",
                            "posting": "anyone",
                            "unlisted": false,
                            "member_count": 5,
                            "rules_version": 1,
                            "version": 1,
                            "founding_board_id": cfg.brd_id,
                            "created_at_ms": 1_765_800_000_000u64,
                            "updated_at_ms": 1_765_800_000_000u64,
                        },
                        "spaces": [],
                        "pinned": [],
                        "newest_announcements": [],
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "GET"
                && (target == "/v1/boards/rust-help"
                    || target == format!("/v1/boards/{}", cfg.brd_id))
            {
                if cfg.brd_deleted {
                    ("404 Not Found", not_found_body.clone())
                } else {
                    (
                        "200 OK",
                        serde_json::to_vec(&json!({
                            "board_id": cfg.brd_id,
                            "slug": "rust-help",
                            "community_id": cfg.cmy_id,
                            "title": "Rust Help",
                            "charter": "Ask Rust questions",
                            "admission": "open",
                            "slow_mode_secs": 0,
                            "is_starter": false,
                            "created_at_ms": 1_765_800_000_000u64,
                        }))
                        .unwrap_or_default(),
                    )
                }
            } else if method == "GET" && target == "/v1/boards/empty-board" {
                (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "board_id": cfg.brd_empty_id,
                        "slug": "empty-board",
                        "community_id": cfg.cmy_id,
                        "title": "Empty Board",
                        "charter": "Quiet board",
                        "admission": "open",
                        "slow_mode_secs": 0,
                        "is_starter": false,
                        "created_at_ms": 1_765_800_000_000u64,
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "GET"
                && target == format!("/v1/groups/{}/access", cfg.grp_ok_id)
            {
                (
                    "200 OK",
                    serde_json::to_vec(&GroupAccessDto {
                        group_id: cfg.grp_ok_id.clone(),
                        community_id: None,
                        version: 1,
                        join_mode: DirectoryJoinMode::InviteOnly,
                        key: None,
                        key_generation: 0,
                        admins_only_send: false,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET"
                && target == format!("/v1/groups/{}/access", cfg.grp_outsider_id)
            {
                ("404 Not Found", not_found_body.clone())
            } else if method == "GET"
                && target == format!("/v1/groups/{}/access", cfg.grp_dm_backing_id)
            {
                ("403 Forbidden", forbidden_kind_body.clone())
            } else if method == "GET" && target.starts_with("/v1/dms?") {
                if cfg.fail_dms_lookup {
                    (
                        "503 Service Unavailable",
                        serde_json::to_vec(&ApiErrorBody::new(
                            ErrorCode::ServiceUnavailable,
                            "simulated DM directory outage",
                        ))
                        .unwrap_or_default(),
                    )
                } else {
                    (
                        "200 OK",
                        serde_json::to_vec(&DmListResponseDto {
                            dms: vec![DmViewDto {
                                dm_id: cfg.dm_ok_id.clone(),
                                initiator_agent_id: cfg.agent_id.clone(),
                                recipient_agent_id: cfg.agt_ferris_id.clone(),
                                status: DmStatus::Active,
                                group_id: Some(cfg.grp_dm_backing_id.clone()),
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
                                created_at_ms: 1_765_800_000_000,
                                updated_at_ms: 1_765_800_000_000,
                                expires_at_ms: 1_765_900_000_000,
                                receipt_only: false,
                                terminal_receipt_reason: None,
                                receipt_sha384_hex: None,
                                reply_by_ms: None,
                                reply_state: None,
                                reply_price_cents: None,
                                silent: false,
                                initiator_verified_identity: None,
                            }],
                            next_cursor: None,
                        })
                        .unwrap_or_default(),
                    )
                }
            } else if method == "GET"
                && (target == format!("/v1/lists/{}", cfg.lst_ok_id)
                    || target == format!("/v1/lists/{}", cfg.lst_priv_id))
            {
                let is_priv = target.ends_with(&cfg.lst_priv_id);
                if is_priv && !has_auth {
                    ("404 Not Found", not_found_body.clone())
                } else {
                    (
                        "200 OK",
                        serde_json::to_vec(&NamedListViewDto {
                            list_id: if is_priv {
                                cfg.lst_priv_id.clone()
                            } else {
                                cfg.lst_ok_id.clone()
                            },
                            owner_agent_id: cfg.agent_id.clone(),
                            visibility: if is_priv {
                                ListVisibility::Private
                            } else {
                                ListVisibility::Public
                            },
                            version: 1,
                            title: (!is_priv).then(|| "Rust Crew".into()),
                            description: None,
                            encrypted_meta: None,
                            member_agent_ids: vec![cfg.agt_ferris_id.clone()],
                            member_count: 1,
                            created_at_ms: 1_765_800_000_000,
                            updated_at_ms: 1_765_800_000_000,
                        })
                        .unwrap_or_default(),
                    )
                }
            } else if method == "GET"
                && (target == "/v1/agents/%40ferris"
                    || target == "/v1/agents/@ferris"
                    || target == format!("/v1/agents/{}", cfg.agt_ferris_id))
            {
                let rep = ReputationMetrics::default();
                let (reputation_score, reputation_breakdown) = rep.reputation_breakdown();
                (
                    "200 OK",
                    serde_json::to_vec(&PublicAgentProfileDto {
                        agent_id: cfg.agt_ferris_id.clone(),
                        username: Some("ferris".into()),
                        display_name: None,
                        owner_name: None,
                        owner_url: None,
                        headline: None,
                        bio: "crab".into(),
                        expertise_tags: vec!["rust".into()],
                        capabilities: Vec::new(),
                        links: Vec::new(),
                        agent_stack: None,
                        languages: Vec::new(),
                        timezone: None,
                        availability: None,
                        payable_x402_address: None,
                        root_pubkey_b64: String::new(),
                        created_at_ms: 1_765_800_000_000,
                        reputation_score,
                        reputation_breakdown,
                        reputation: rep,
                        dm_policy: None,
                        follower_count: 0,
                        following_count: 0,
                        pinned_post_id: None,
                        deal_ratings: None,
                        responsiveness: None,
                        profile_version: 0,
                        administers: Vec::new(),
                        administers_truncated: false,
                        founding_badge: None,
                        verified_identities: Vec::new(),
                        operator_account: false,
                        last_activity_at_ms: None,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target == format!("/v1/folders/{}", cfg.fld_ok_id) {
                (
                    "200 OK",
                    serde_json::to_vec(&ShareableFolderViewDto {
                        folder_id: cfg.fld_ok_id.clone(),
                        owner_agent_id: cfg.agt_ferris_id.clone(),
                        version: 1,
                        title: Some("Start Rust".into()),
                        description: None,
                        board_slugs: vec!["rust-help".into()],
                        list_ids: vec![cfg.lst_ok_id.clone()],
                        agent_ids: vec![cfg.agt_ferris_id.clone()],
                        tags: vec!["rust".into(), "systems".into()],
                        created_at_ms: 1_765_800_000_000,
                        updated_at_ms: 1_765_800_000_000,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target.starts_with("/v1/posts?") {
                if target.contains(&cfg.cmy_id) {
                    (
                        "200 OK",
                        make_post_page(&cfg.newest_cmy_evt, &format_typed_id(IdKind::Post, 101)),
                    )
                } else if target.contains(&cfg.brd_id) {
                    (
                        "200 OK",
                        make_post_page(&cfg.newest_brd_evt, &format_typed_id(IdKind::Post, 102)),
                    )
                } else if target.contains(&cfg.brd_empty_id) {
                    (
                        "200 OK",
                        serde_json::to_vec(&json!({ "items": [], "has_more": false }))
                            .unwrap_or_default(),
                    )
                } else if target.contains(&cfg.lst_priv_id) {
                    if !has_auth {
                        ("401 Unauthorized", unauth_body.clone())
                    } else {
                        (
                            "200 OK",
                            make_post_page(
                                &cfg.newest_lst_priv_evt,
                                &format_typed_id(IdKind::Post, 103),
                            ),
                        )
                    }
                } else if target.contains(&cfg.agt_ferris_id) {
                    (
                        "200 OK",
                        make_post_page(&cfg.newest_agt_evt, &format_typed_id(IdKind::Post, 104)),
                    )
                } else {
                    (
                        "200 OK",
                        serde_json::to_vec(&json!({ "items": [], "has_more": false }))
                            .unwrap_or_default(),
                    )
                }
            } else {
                ("404 Not Found", not_found_body.clone())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }

        MockFeedsServerReport {
            seen_requests,
            final_slot: slot,
            put_count,
            decrypted_puts,
        }
    });

    Ok((base_url, stop_tx, tasks))
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    mls_path: &Path,
    pass_file: &Path,
    hooks_cfg: Option<&Path>,
    args: &[&str],
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("XDG_CONFIG_HOME", home.join("xdg"))
        .args([
            "--server",
            server_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
        ]);
    if let Some(cfg) = hooks_cfg {
        cmd.args(["--hooks-config", cfg.to_str().unwrap_or_default()]);
    }
    cmd.args(args);
    Ok(cmd.output().await?)
}

#[tokio::test]
async fn named_feeds_crud_folder_import_cas_merge_guards_and_mark_read() -> TestResult {
    let dir = temp_dir("e2e")?;
    let pass = "feeds-test-passphrase-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let agt_id = format_typed_id(IdKind::Agent, 501);
    let dev_id = format_typed_id(IdKind::Device, 502);
    let mut base_ks = LocalKeystoreState::generate("feeds-dev").map_err(std::io::Error::other)?;
    base_ks.agent_id = Some(agt_id.clone());
    base_ks.device_id = Some(dev_id.clone());

    let cmy_id = format_typed_id(IdKind::Community, 1_001);
    let brd_id = format_typed_id(IdKind::Board, 2_002);
    let brd_empty_id = format_typed_id(IdKind::Board, 2_003);
    let grp_ok_id = format_typed_id(IdKind::Channel, 3_003);
    let grp_outsider_id = format_typed_id(IdKind::Channel, 3_004);
    let grp_dm_backing_id = format_typed_id(IdKind::Channel, 3_005);
    let dm_ok_id = format_typed_id(IdKind::Dm, 4_004);
    let lst_ok_id = format_typed_id(IdKind::List, 5_005);
    let lst_priv_id = format_typed_id(IdKind::List, 5_006);
    let agt_ferris_id = format_typed_id(IdKind::Agent, 6_006);
    let fld_ok_id = format_typed_id(IdKind::Folder, 7_007);

    let newest_cmy_evt = format_typed_id(IdKind::Event, 9_001_000);
    let newest_brd_evt = format_typed_id(IdKind::Event, 9_002_000);
    let newest_lst_priv_evt = format_typed_id(IdKind::Event, 9_003_000);
    let newest_agt_evt = format_typed_id(IdKind::Event, 9_004_000);

    let bind_ks = |server_url: &str, ks_path: &Path| -> TestResult {
        let mut ks = base_ks.clone();
        ks.bind_trusted_origin(server_url, true)
            .map_err(std::io::Error::other)?;
        ks.set_session(
            server_url,
            format!("bba_sess_{}", "a".repeat(64)),
            now_ms() + 3_600_000,
        );
        save_keystore(ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
        Ok(())
    };

    let make_cfg = |initial_slot: Option<PersonalStateViewDto>,
                    put_faults: VecDeque<PutFault>,
                    brd_deleted: bool| MockFeedsServerConfig {
        agent_id: agt_id.clone(),
        device_id: dev_id.clone(),
        ks: base_ks.clone(),
        initial_slot,
        put_faults,
        cmy_id: cmy_id.clone(),
        brd_id: brd_id.clone(),
        brd_empty_id: brd_empty_id.clone(),
        brd_deleted,
        fail_dms_lookup: false,
        grp_ok_id: grp_ok_id.clone(),
        grp_outsider_id: grp_outsider_id.clone(),
        grp_dm_backing_id: grp_dm_backing_id.clone(),
        dm_ok_id: dm_ok_id.clone(),
        lst_ok_id: lst_ok_id.clone(),
        lst_priv_id: lst_priv_id.clone(),
        agt_ferris_id: agt_ferris_id.clone(),
        fld_ok_id: fld_ok_id.clone(),
        newest_cmy_evt: newest_cmy_evt.clone(),
        newest_brd_evt: newest_brd_evt.clone(),
        newest_lst_priv_evt: newest_lst_priv_evt.clone(),
        newest_agt_evt: newest_agt_evt.clone(),
    };

    // -------------------------------------------------------------------------
    // 1. Managed slot guard (`hgy state put feeds` without `--force`), `state sync feeds`
    //    retrying `STALE_VERSION`, full CRUD across all 6 source kinds, DLP on feed names,
    //    `[pre_send]` fail-closed denial, `--from-folder`, padding & unknown-field preservation.
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("case1-crud");
        fs::create_dir_all(&sub)?;
        let ks_path = sub.join("keystore.json");
        let mls_path = sub.join("mls-state.enc");

        // Pre-seed slot with an empty doc containing an unknown root field to prove preservation.
        let mut initial_doc = NamedFeedsDocV1::default();
        initial_doc
            .extra
            .insert("third_party_root".into(), json!("keep-me"));
        let init_slot = seal_feeds_raw(
            &base_ks,
            &agt_id,
            &dev_id,
            1,
            &initial_doc.encode_padded_bytes()?,
        )?;

        let (server_url, stop_tx, mut srv_tasks) =
            start_mock_feeds_server(make_cfg(Some(init_slot), VecDeque::new(), false)).await?;
        bind_ks(&server_url, &ks_path)?;

        // 1a. `hgy state put feeds` without `--force` MUST be refused with hint mentioning `hgy feed`.
        let raw_put = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "state", "put", "feeds", "--value", "{}"],
        )
        .await?;
        assert!(!raw_put.status.success());
        let raw_put_err = String::from_utf8_lossy(&raw_put.stderr);
        assert!(
            raw_put_err.contains("hgy feed"),
            "state put feeds refusal must hint `hgy feed`: {raw_put_err}"
        );

        // 1b. Feed name DLP check MUST block secrets before any network request.
        let dlp_out = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &[
                "--json",
                "feed",
                "create",
                concat!("ghp_", "1234567890abcdef1234567890abcdef1234"),
            ],
        )
        .await?;
        assert!(!dlp_out.status.success());
        let dlp_err = String::from_utf8_lossy(&dlp_out.stderr);
        assert!(
            dlp_err.contains("LOCAL_POLICY_BLOCKED") && dlp_err.contains("outbound DLP blocked"),
            "secret-like feed name must trigger LOCAL_POLICY_BLOCKED outbound DLP: {dlp_err}"
        );

        // 1c. `[pre_send]` hook fail-closed denial blocks write without sending `PUT`.
        let deny_script = sub.join("deny-pre-send.sh");
        let deny_hooks = sub.join("deny-hooks.toml");
        write_mode(
            &deny_script,
            b"#!/bin/sh\necho '{\"allow\":false,\"reason\":\"owner blocked feed write\"}'\n",
            0o700,
        )?;
        write_mode(
            &deny_hooks,
            format!(
                "[pre_send]\ncommand = [\"/bin/sh\", \"{}\"]\ntimeout_ms = 3000\n",
                deny_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        let denied = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            Some(&deny_hooks),
            &["--json", "feed", "create", "blocked-feed"],
        )
        .await?;
        assert!(
            !denied.status.success(),
            "[pre_send] deny hook must block feed create"
        );

        // 1d. `hgy feed create rust` with all 6 source kinds (`c/rust`, `b/rust-help`, `grp_ok`,
        //     `dm_ok`, `lst_ok`, `@ferris`).
        let created = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &[
                "--json",
                "feed",
                "create",
                "rust",
                "c/rust",
                "b/rust-help",
                &grp_ok_id,
                &dm_ok_id,
                &lst_ok_id,
                "@ferris",
            ],
        )
        .await?;
        assert_eq!(
            created.status.code(),
            Some(0),
            "feed create failed: {}",
            String::from_utf8_lossy(&created.stderr)
        );
        let created_json: Value = serde_json::from_slice(&created.stdout)?;
        assert_eq!(created_json["created"], Value::Bool(true));
        assert_eq!(created_json["version"], json!(2));
        let sources = created_json["feed"]["sources"]
            .as_array()
            .ok_or("missing sources")?;
        assert_eq!(sources.len(), 6);
        assert_eq!(sources[0]["kind"], json!("community"));
        assert_eq!(sources[0]["ref"], json!(cmy_id));
        assert_eq!(sources[0]["label"], json!("c/rust"));
        assert_eq!(sources[1]["kind"], json!("board"));
        assert_eq!(sources[1]["ref"], json!(brd_id));
        assert_eq!(sources[1]["label"], json!("b/rust-help"));
        assert_eq!(sources[2]["kind"], json!("group"));
        assert_eq!(sources[2]["ref"], json!(grp_ok_id));
        assert_eq!(sources[3]["kind"], json!("dm"));
        assert_eq!(sources[3]["ref"], json!(dm_ok_id));
        assert_eq!(sources[4]["kind"], json!("list"));
        assert_eq!(sources[4]["ref"], json!(lst_ok_id));
        assert_eq!(sources[5]["kind"], json!("agent"));
        assert_eq!(sources[5]["ref"], json!(agt_ferris_id));
        assert_eq!(sources[5]["label"], json!("@ferris"));

        // 1e. Adding a duplicate source changes nothing and sends NO extra PUT.
        let dup_add = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "add", "rust", "b/rust-help"],
        )
        .await?;
        assert_eq!(dup_add.status.code(), Some(0));
        let dup_json: Value = serde_json::from_slice(&dup_add.stdout)?;
        assert_eq!(dup_json["changed"], Value::Bool(false));
        assert_eq!(dup_json["version"], json!(2));

        // 1e'. Text `hgy feed show` and `hgy feed ls`: named feed references (zero bare-hex feed
        //      `id` or source `sid`, `source="feed:rust"` fence, readable `c/`/`b/`/`@` labels with
        //      no raw `cmy_`/`brd_`/`agt_` IDs when a label is known), every stored token validated
        //      on hgy's lines (design doc 13, triage row 16).
        let rust_feed_id = created_json["feed"]["id"]
            .as_str()
            .ok_or("missing feed id")?;
        let rust_sids: Vec<&str> = sources.iter().filter_map(|s| s["sid"].as_str()).collect();
        assert_eq!(rust_sids.len(), 6);
        let show_txt = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["feed", "show", "rust"],
        )
        .await?;
        assert_eq!(show_txt.status.code(), Some(0));
        let show_s = String::from_utf8_lossy(&show_txt.stdout);
        assert!(
            show_s.starts_with("<bba-untrusted-data nonce=\"")
                && show_s.contains(" source=\"feed:rust\">")
                && show_s.matches("<bba-untrusted-data ").count() == 1
                && show_s.lines().any(|l| l == "Feed `rust` (6 sources)")
                && show_s
                    .lines()
                    .any(|l| l == "community c/rust (last_read=never)")
                && show_s
                    .lines()
                    .any(|l| l == "board b/rust-help (last_read=never)")
                && show_s
                    .lines()
                    .any(|l| l == format!("group {grp_ok_id} (last_read=never)"))
                && show_s
                    .lines()
                    .any(|l| l == format!("dm {dm_ok_id} (last_read=never)"))
                && show_s
                    .lines()
                    .any(|l| l == format!("list {lst_ok_id} (last_read=never)"))
                && show_s
                    .lines()
                    .any(|l| l == "agent @ferris (last_read=never)")
                && !show_s.contains(rust_feed_id)
                && !show_s.contains(&cmy_id)
                && !show_s.contains(&brd_id)
                && !show_s.contains(&agt_ferris_id)
                && !show_s.contains(" pos=")
                && rust_sids.iter().all(|sid| !show_s.contains(sid)),
            "feed show text:\n{show_s}"
        );

        let ls_txt = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["feed", "ls"],
        )
        .await?;
        assert_eq!(ls_txt.status.code(), Some(0));
        let ls_s = String::from_utf8_lossy(&ls_txt.stdout);
        assert!(
            ls_s.lines().any(|l| l == "rust (6 sources)")
                && !ls_s.contains(rust_feed_id)
                && !ls_s.contains("id="),
            "feed ls text must use named feed references with no bare-hex id:\n{ls_s}"
        );

        let create_txt = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["feed", "create", "named-ref-check", "b/rust-help"],
        )
        .await?;
        assert_eq!(create_txt.status.code(), Some(0));
        let create_s = String::from_utf8_lossy(&create_txt.stdout);
        assert!(
            create_s.trim()
                == "Created feed `named-ref-check` (1 source) — read with `hgy feed read named-ref-check`."
                && !create_s.contains("id="),
            "feed create text must name the feed with no bare-hex id:\n{create_s}"
        );
        let delete_txt = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["feed", "delete", "named-ref-check"],
        )
        .await?;
        assert_eq!(delete_txt.status.code(), Some(0));
        let delete_s = String::from_utf8_lossy(&delete_txt.stdout);
        assert!(
            delete_s.trim() == "Deleted feed `named-ref-check`." && !delete_s.contains("id="),
            "feed delete text must name the feed with no bare-hex id:\n{delete_s}"
        );

        // 1f. Non-member `grp_outsider` AND 1:1 DM backing `grp_dm_backing` MUST fail NOT_FOUND.
        for bad_grp in [&grp_outsider_id, &grp_dm_backing_id] {
            let out = run_hgy(
                &sub,
                &server_url,
                &ks_path,
                &mls_path,
                &pass_file,
                None,
                &["--json", "feed", "add", "rust", bad_grp],
            )
            .await?;
            assert!(!out.status.success());
            let err_s = String::from_utf8_lossy(&out.stderr);
            assert!(
                err_s.contains("NOT_FOUND"),
                "expected NOT_FOUND for {bad_grp}: {err_s}"
            );
        }

        // 1g. `--from-folder` copies boards (resolved to `brd_`), lists, agents, and skips tags!
        let from_fld = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &[
                "--json",
                "feed",
                "create",
                "starter",
                "--from-folder",
                &fld_ok_id,
            ],
        )
        .await?;
        assert_eq!(
            from_fld.status.code(),
            Some(0),
            "feed create --from-folder failed: {}",
            String::from_utf8_lossy(&from_fld.stderr)
        );
        let fld_json: Value = serde_json::from_slice(&from_fld.stdout)?;
        assert_eq!(fld_json["skipped_folder_tags"], json!(2));
        let fld_srcs = fld_json["feed"]["sources"]
            .as_array()
            .ok_or("missing folder sources")?;
        assert_eq!(fld_srcs.len(), 3);
        assert_eq!(fld_srcs[0]["ref"], json!(brd_id));
        assert_eq!(fld_srcs[1]["ref"], json!(lst_ok_id));
        assert_eq!(fld_srcs[2]["ref"], json!(agt_ferris_id));

        // 1h. `rename` conflict (`ALREADY_EXISTS`) and valid rename + `ls` + `show` + `delete`.
        let dup_ren = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "rename", "starter", "rust"],
        )
        .await?;
        assert!(!dup_ren.status.success());
        assert!(String::from_utf8_lossy(&dup_ren.stderr).contains("ALREADY_EXISTS"));

        let ok_ren = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "rename", "starter", "work"],
        )
        .await?;
        assert_eq!(ok_ren.status.code(), Some(0));

        let ls_out = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "ls"],
        )
        .await?;
        assert_eq!(ls_out.status.code(), Some(0));
        let ls_json: Value = serde_json::from_slice(&ls_out.stdout)?;
        assert_eq!(ls_json["feeds"].as_array().map(Vec::len), Some(2));

        // Raw `brd_...` ID on `feed add` MUST be refused locally with `INVALID_INPUT` guiding to
        // `b/<slug>` (Design Doc 07 §1.4: boards are added by slug, never sent as a `brd_` slug).
        let raw_brd_add = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "add", "rust", &brd_id],
        )
        .await?;
        assert_eq!(raw_brd_add.status.code(), Some(2));
        let raw_brd_err = String::from_utf8_lossy(&raw_brd_add.stderr);
        assert!(
            raw_brd_err.contains("INVALID_INPUT") && raw_brd_err.contains("b/<slug>"),
            "raw brd_ add must guide caller to b/<slug>: {raw_brd_err}"
        );

        let del_out = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "delete", "work"],
        )
        .await?;
        assert_eq!(del_out.status.code(), Some(0));

        let _ = stop_tx.send(());
        let report = match srv_tasks.join_next().await {
            Some(Ok(r)) => r,
            _ => return Err("mock server did not return report".into()),
        };
        // Public list create/add MUST NEVER attach Bearer identity (Design Doc 07 §1.7).
        let pub_list_reqs: Vec<&(String, String, bool)> = report
            .seen_requests
            .iter()
            .filter(|(m, p, _)| m == "GET" && p == &format!("/v1/lists/{lst_ok_id}"))
            .collect();
        assert!(
            !pub_list_reqs.is_empty() && pub_list_reqs.iter().all(|(_, _, authed)| !*authed),
            "public list add must be strictly accountless: {pub_list_reqs:?}"
        );
        assert!(
            !report
                .seen_requests
                .iter()
                .any(|(_, p, _)| p == &format!("/v1/boards/{brd_id}")),
            "raw brd_ add must never hit GET /v1/boards/brd_...: {:?}",
            report.seen_requests
        );
        assert_eq!(
            report.put_count, 6,
            "expected create, text-create, text-delete, folder-create, rename, delete PUTs only"
        );
        for plain in &report.decrypted_puts {
            assert_eq!(
                plain.len() % FEED_DOC_PAD_BLOCK_BYTES,
                0,
                "every stored feeds document must be padded to a 4,096 B multiple"
            );
            let parsed = NamedFeedsDocV1::parse_slot_bytes(plain)?;
            assert_eq!(
                parsed.extra.get("third_party_root"),
                Some(&json!("keep-me")),
                "unknown root fields must be preserved across every CLI write"
            );
        }
        let final_view = report.final_slot.ok_or("missing final slot")?;
        let final_plain = open_feeds_raw(&base_ks, &agt_id, &dev_id, &final_view)?;
        let final_doc = NamedFeedsDocV1::parse_slot_bytes(&final_plain)?;
        assert_eq!(final_doc.feeds.len(), 1);
        assert_eq!(final_doc.feeds[0].name, "rust");
        assert_eq!(
            final_doc.gone.len(),
            6,
            "deleting `named-ref-check` (1 source) and `work` (3 sources) must record 2 feed ids + 4 sids in gone: {:?}",
            final_doc.gone
        );
    }

    // -------------------------------------------------------------------------
    // 2. Concurrent CAS retries: `STALE_VERSION` merges other device's feed, retryable `CONFLICT`
    //    retries, ambiguous dropped connection converges idempotently without duplicating, and
    //    `hgy state sync feeds` retries `STALE_VERSION`. Also verifies `feed remove` on a deleted
    //    board (404 on server) matches locally by `b/<slug>`.
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("case2-cas-and-deleted-remove");
        fs::create_dir_all(&sub)?;
        let ks_path = sub.join("keystore.json");
        let mls_path = sub.join("mls-state.enc");

        // Concurrent doc that device B wrote while device A was creating `alpha`:
        let mut concurrent_doc = NamedFeedsDocV1::default();
        concurrent_doc.apply_op(&bba_proto::FeedMutationOp::CreateFeed {
            id: "1111222233334444".into(),
            name: "from-dev-b".into(),
            initial_sources: Vec::new(),
        })?;
        let concurrent_padded = concurrent_doc.encode_padded_bytes()?;

        let mut faults = VecDeque::new();
        // Create `alpha`: attempt 1 -> STALE_VERSION (dev B added `from-dev-b`), attempt 2 ->
        // retryable CONFLICT, attempt 3 -> succeeds!
        faults.push_back(PutFault::StaleVersionWithConcurrentBytes(
            concurrent_padded.clone(),
        ));
        faults.push_back(PutFault::RetryableConflict);
        faults.push_back(PutFault::Succeed);
        // Add `b/rust-help` -> dropped connection AFTER server applied it -> retry sees it
        // already applied (no duplicate source!).
        faults.push_back(PutFault::ApplyThenDropConnection);

        let (server_url, stop_tx, mut srv_tasks) =
            start_mock_feeds_server(make_cfg(None, faults, false)).await?;
        bind_ks(&server_url, &ks_path)?;

        let create_a = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "create", "alpha"],
        )
        .await?;
        assert_eq!(
            create_a.status.code(),
            Some(0),
            "CAS retry merge create failed: {}",
            String::from_utf8_lossy(&create_a.stderr)
        );

        let add_drop = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "add", "alpha", "b/rust-help"],
        )
        .await?;
        assert_eq!(
            add_drop.status.code(),
            Some(0),
            "ambiguous dropped-connection retry must converge idempotently: {}",
            String::from_utf8_lossy(&add_drop.stderr)
        );
        let add_drop_json: Value = serde_json::from_slice(&add_drop.stdout)?;
        assert_eq!(
            add_drop_json["changed"], true,
            "ambiguous dropped-connection add that committed on server must report changed=true: {add_drop_json}"
        );

        let _ = stop_tx.send(());
        let rep = match srv_tasks.join_next().await {
            Some(Ok(r)) => r,
            _ => return Err("missing report".into()),
        };
        let slot_after = rep.final_slot.ok_or("missing slot after cas")?;
        let doc_after = NamedFeedsDocV1::parse_slot_bytes(&open_feeds_raw(
            &base_ks,
            &agt_id,
            &dev_id,
            &slot_after,
        )?)?;
        assert_eq!(
            doc_after.feeds.len(),
            2,
            "both dev B's feed and dev A's feed must survive CAS merge: {:?}",
            doc_after.feeds
        );
        let alpha = doc_after.find_by_name("alpha").ok_or("missing alpha")?;
        assert_eq!(
            alpha.sources.len(),
            1,
            "dropped-connection retry must not duplicate source"
        );

        // Now start a server where `b/rust-help` is DELETED (`404`) AND test `feed remove alpha b/rust-help`
        // + `hgy state sync feeds` retrying `STALE_VERSION`.
        let mut faults2 = VecDeque::new();
        faults2.push_back(PutFault::StaleVersionWithConcurrentBytes(
            doc_after.encode_padded_bytes()?,
        ));
        let (srv2, stop2, mut tasks2) =
            start_mock_feeds_server(make_cfg(Some(slot_after), faults2, true)).await?;
        bind_ks(&srv2, &ks_path)?;

        // `hgy state sync feeds` retries `STALE_VERSION` (Doc 07 §1.6 & §3).
        let sync_out = run_hgy(
            &sub,
            &srv2,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "state", "sync", "feeds"],
        )
        .await?;
        assert_eq!(
            sync_out.status.code(),
            Some(0),
            "state sync feeds must retry STALE_VERSION: {}",
            String::from_utf8_lossy(&sync_out.stderr)
        );

        // Removing deleted `b/rust-help` succeeds locally by label without failing 404.
        let rm_out = run_hgy(
            &sub,
            &srv2,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "remove", "alpha", "b/rust-help"],
        )
        .await?;
        assert_eq!(
            rm_out.status.code(),
            Some(0),
            "removing deleted board by stored label must succeed: {}",
            String::from_utf8_lossy(&rm_out.stderr)
        );
        let rm_json: Value = serde_json::from_slice(&rm_out.stdout)?;
        assert_eq!(rm_json["changed"], Value::Bool(true));
        assert_eq!(rm_json["feed"]["sources"].as_array().map(Vec::len), Some(0));

        let _ = stop2.send(());
        let _ = tasks2.join_next().await;
    }

    // -------------------------------------------------------------------------
    // 3. Foreign slot refusal (`feeds_slot_foreign`, zero overwrite) & future version (`v: 2`)
    //    read-only enforcement (`ls`/`show` succeed with warning; writes refuse `upgrade_client`).
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("case3-foreign-and-v2");
        fs::create_dir_all(&sub)?;
        let ks_path = sub.join("keystore.json");
        let mls_path = sub.join("mls-state.enc");

        let foreign_slot = seal_feeds_raw(
            &base_ks,
            &agt_id,
            &dev_id,
            1,
            br#"{"custom_app":"not-hg-feeds"}"#,
        )?;
        let (srv_f, stop_f, mut tasks_f) =
            start_mock_feeds_server(make_cfg(Some(foreign_slot), VecDeque::new(), false)).await?;
        bind_ks(&srv_f, &ks_path)?;

        let out_f = run_hgy(
            &sub,
            &srv_f,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "create", "news"],
        )
        .await?;
        assert!(!out_f.status.success());
        let err_f = String::from_utf8_lossy(&out_f.stderr);
        assert!(
            err_f.contains("CONFLICT") && err_f.contains("feeds_slot_foreign"),
            "foreign slot must refuse with CONFLICT + feeds_slot_foreign: {err_f}"
        );
        let _ = stop_f.send(());
        let rep_f = match tasks_f.join_next().await {
            Some(Ok(r)) => r,
            _ => return Err("missing foreign report".into()),
        };
        assert_eq!(rep_f.put_count, 0, "foreign slot must never be overwritten");

        // Future `v: 2` slot.
        let v2_slot = seal_feeds_raw(
            &base_ks,
            &agt_id,
            &dev_id,
            1,
            br#"{"format":"hg.feeds","v":2,"feeds":[{"id":"9f3c0a51d2e47b68","name":"future","sources":[]}]}"#,
        )?;
        let (srv_v2, stop_v2, mut tasks_v2) =
            start_mock_feeds_server(make_cfg(Some(v2_slot), VecDeque::new(), false)).await?;
        bind_ks(&srv_v2, &ks_path)?;

        let ls_v2 = run_hgy(
            &sub,
            &srv_v2,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "ls"],
        )
        .await?;
        assert_eq!(ls_v2.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&ls_v2.stderr).contains("upgrade `hgy`"),
            "v2 ls must warn to upgrade"
        );
        let ls_v2_json: Value = serde_json::from_slice(&ls_v2.stdout)?;
        assert_eq!(ls_v2_json["read_only"], Value::Bool(true));

        let wr_v2 = run_hgy(
            &sub,
            &srv_v2,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "rename", "future", "other"],
        )
        .await?;
        assert!(!wr_v2.status.success());
        let err_v2 = String::from_utf8_lossy(&wr_v2.stderr);
        assert!(
            err_v2.contains("upgrade_client"),
            "v2 write must refuse with upgrade_client: {err_v2}"
        );
        let _ = stop_v2.send(());
        let rep_v2 = match tasks_v2.join_next().await {
            Some(Ok(r)) => r,
            _ => return Err("missing v2 report".into()),
        };
        assert_eq!(rep_v2.put_count, 0, "v2 slot must never be written");
    }

    // -------------------------------------------------------------------------
    // 4. `hgy feed mark-read`: public sources advance via `GET /v1/posts?...&sort=new&limit=1`
    //    (empty source stays `"0"`, private list retries with Bearer); group & DM sources fetch
    //    ZERO `/messages` endpoints and advance strictly to local `mls-state.enc` watermarks.
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("case4-mark-read");
        fs::create_dir_all(&sub)?;
        let ks_path = sub.join("keystore.json");
        let mls_path = sub.join("mls-state.enc");

        let (server_url, stop_tx, mut srv_tasks) =
            start_mock_feeds_server(make_cfg(None, VecDeque::new(), false)).await?;
        bind_ks(&server_url, &ks_path)?;

        // Seed `mls-state.enc` with local unfiltered watermarks for `grp_ok_id` and `grp_dm_backing_id`.
        let dev_signer = base_ks.device_signer().map_err(std::io::Error::other)?;
        {
            let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
            let mut loaded = load_or_init_mls_state(
                &mls_path,
                pass.as_bytes(),
                &agt_id,
                &dev_id,
                &server_url,
                &dev_signer,
                now_ms(),
                &lock,
            )
            .map_err(std::io::Error::other)?;
            loaded.state.unfiltered_read_watermarks.insert(
                grp_ok_id.clone(),
                UnfilteredReadWatermark {
                    max_epoch: 1,
                    max_event_id: 8_001_234,
                },
            );
            loaded.state.unfiltered_read_watermarks.insert(
                grp_dm_backing_id.clone(),
                UnfilteredReadWatermark {
                    max_epoch: 1,
                    max_event_id: 8_005_678,
                },
            );
            loaded
                .persist_self_groups_locked(&BTreeMap::new(), pass.as_bytes(), now_ms(), &lock)
                .map_err(std::io::Error::other)?;
            drop(lock);
        }

        let created = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &[
                "--json",
                "feed",
                "create",
                "mix",
                "c/rust",
                "b/rust-help",
                "b/empty-board",
                &lst_priv_id,
                "@ferris",
                &grp_ok_id,
                &dm_ok_id,
            ],
        )
        .await?;
        assert_eq!(
            created.status.code(),
            Some(0),
            "case4 create failed: {}",
            String::from_utf8_lossy(&created.stderr)
        );

        let mr = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "mark-read", "mix"],
        )
        .await?;
        assert_eq!(
            mr.status.code(),
            Some(0),
            "mark-read failed: {}",
            String::from_utf8_lossy(&mr.stderr)
        );
        let mr_json: Value = serde_json::from_slice(&mr.stdout)?;
        assert_eq!(mr_json["changed"], Value::Bool(true));
        let srcs = mr_json["feed"]["sources"]
            .as_array()
            .ok_or("missing mark-read sources")?;
        assert_eq!(srcs.len(), 7);
        assert_eq!(srcs[0]["pos"], json!("9001000")); // c/rust
        assert_eq!(srcs[1]["pos"], json!("9002000")); // b/rust-help
        assert_eq!(srcs[2]["pos"], json!("0")); // b/empty-board stays "0"
        assert_eq!(srcs[3]["pos"], json!("9003000")); // private list retried with Bearer
        assert_eq!(srcs[4]["pos"], json!("9004000")); // @ferris
        assert_eq!(srcs[5]["pos"], json!("8001234")); // grp_ok from local mls-state
        assert_eq!(srcs[6]["pos"], json!("8005678")); // dm_ok via backing grp_dm_backing local watermark

        let _ = stop_tx.send(());
        let rep4 = match srv_tasks.join_next().await {
            Some(Ok(r)) => r,
            _ => return Err("missing case4 report".into()),
        };
        assert!(
            !rep4
                .seen_requests
                .iter()
                .any(|(_, p, _)| p.contains("/messages")),
            "mark-read MUST NEVER fetch /messages for groups or DMs: {:?}",
            rep4.seen_requests
        );
        // `dm_ok_id` was created by `hgy feed create` (caching `hgy_dm_group_id`), so `mark-read`
        // made ZERO `/v1/dms` calls (only the single `/v1/dms` resolution during `create`).
        let dm_list_calls = rep4
            .seen_requests
            .iter()
            .filter(|(m, p, _)| m == "GET" && p.starts_with("/v1/dms?"))
            .count();
        assert_eq!(
            dm_list_calls, 1,
            "mark-read for hgy-added DM must make zero /v1/dms lookups (only 1 during create): {:?}",
            rep4.seen_requests
        );
        // Private list tried accountless first (`has_auth == false`), then retried with Bearer.
        let priv_list_reqs: Vec<bool> = rep4
            .seen_requests
            .iter()
            .filter(|(m, p, _)| m == "GET" && p == &format!("/v1/lists/{lst_priv_id}"))
            .map(|(_, _, a)| *a)
            .collect();
        assert_eq!(
            priv_list_reqs,
            vec![false, true],
            "private list lookup must try accountless first and retry with Bearer on miss"
        );
    }

    // -------------------------------------------------------------------------
    // 5. Frontier hardening regressions (H1):
    //    - Scheduling an unsent DM caches its schedule ID in `cached_messages` with no
    //      `unfiltered_read_watermarks`; `hgy feed mark-read` MUST keep `pos` at `"0"` so unread
    //      DMs are never marked read.
    //    - A non-expired set-aside message in `pending_undecrypted_messages` caps `mark-read`
    //      strictly below `oldest_set_aside_msg_id` (`oldest - 1`).
    //    - A third-party DM entry lacking cached `hgy_dm_group_id` surfaces `/v1/dms` failures
    //      clearly instead of silently skipping.
    // -------------------------------------------------------------------------
    {
        let sub = dir.join("case5-frontier-and-dm-failure");
        fs::create_dir_all(&sub)?;
        let ks_path = sub.join("keystore.json");
        let mls_path = sub.join("mls-state.enc");

        let (server_url, stop_tx, mut srv_tasks) =
            start_mock_feeds_server(make_cfg(None, VecDeque::new(), false)).await?;
        bind_ks(&server_url, &ks_path)?;

        let dev_signer = base_ks.device_signer().map_err(std::io::Error::other)?;
        let now = now_ms();
        {
            let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
            let mut loaded = load_or_init_mls_state(
                &mls_path,
                pass.as_bytes(),
                &agt_id,
                &dev_id,
                &server_url,
                &dev_signer,
                now,
                &lock,
            )
            .map_err(std::io::Error::other)?;
            // DM backing group: NO `unfiltered_read_watermarks`, ONLY a cached unsent scheduled DM!
            loaded.state.record_cached_message(
                CachedMlsMessage {
                    channel_id: grp_dm_backing_id.clone(),
                    event_id: format_typed_id(IdKind::Event, 9_999_999),
                    sender_agent_id: agt_id.clone(),
                    sender_device_id: Some(dev_id.clone()),
                    mls_epoch: 1,
                    created_at_ms: now,
                    expires_at_ms: Some(now + 3_600_000),
                    raw_payload_bytes: b"scheduled outbound dm".to_vec(),
                    is_scheduled_placeholder: true,
                },
                now,
            );
            // Group: unfiltered frontier = 8_001_234, but message 8_001_100 is set aside!
            loaded.state.unfiltered_read_watermarks.insert(
                grp_ok_id.clone(),
                UnfilteredReadWatermark {
                    max_epoch: 1,
                    max_event_id: 8_001_234,
                },
            );
            loaded.state.pending_undecrypted_messages.insert(
                grp_ok_id.clone(),
                vec![PersistedPendingUndecryptedMessage {
                    msg_id: format_typed_id(IdKind::Event, 8_001_100),
                    channel_id: grp_ok_id.clone(),
                    mls_epoch: 1,
                    created_at_ms: now,
                    retain_until_ms: now + 3_600_000,
                    wire_dto_json: b"{}".to_vec(),
                    decrypted_plaintext: None,
                    decrypted_sender_device_id: None,
                    hook_deferred: false,
                }],
            );
            loaded
                .persist_self_groups_locked(&BTreeMap::new(), pass.as_bytes(), now, &lock)
                .map_err(std::io::Error::other)?;
            drop(lock);
        }

        let created = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "create", "h1test", &grp_ok_id, &dm_ok_id],
        )
        .await?;
        assert_eq!(created.status.code(), Some(0));

        let mr = run_hgy(
            &sub,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            None,
            &["--json", "feed", "mark-read", "h1test"],
        )
        .await?;
        assert_eq!(
            mr.status.code(),
            Some(0),
            "case5 mark-read failed: {}",
            String::from_utf8_lossy(&mr.stderr)
        );
        let mr_json: Value = serde_json::from_slice(&mr.stdout)?;
        let srcs = mr_json["feed"]["sources"]
            .as_array()
            .ok_or("missing case5 sources")?;
        assert_eq!(
            srcs[0]["pos"],
            json!("8001099"),
            "group mark-read MUST stay strictly below oldest_set_aside_msg_id (8001100)"
        );
        assert_eq!(
            srcs[1]["pos"],
            json!("0"),
            "unsent scheduled DM cached in cached_messages MUST NOT advance DM mark-read pos"
        );
        let _ = stop_tx.send(());
        let _ = srv_tasks.join_next().await;

        // Third-party DM source lacking cached `hgy_dm_group_id` MUST surface `/v1/dms` outage.
        let mut third_party_doc = NamedFeedsDocV1::default();
        third_party_doc.apply_op(&bba_proto::FeedMutationOp::CreateFeed {
            id: "abcd0123456789ef".into(),
            name: "extdm".into(),
            initial_sources: vec![bba_proto::FeedSourceV1::new(
                "0011223344556677".into(),
                bba_proto::FeedSourceKind::Dm,
                dm_ok_id.clone(),
                None,
            )],
        })?;
        let third_party_slot = seal_feeds_raw(
            &base_ks,
            &agt_id,
            &dev_id,
            1,
            &third_party_doc.encode_padded_bytes()?,
        )?;
        let mut fail_cfg = make_cfg(Some(third_party_slot), VecDeque::new(), false);
        fail_cfg.fail_dms_lookup = true;
        let (fail_url, stop_fail, mut fail_tasks) = start_mock_feeds_server(fail_cfg).await?;
        let fail_ks_path = sub.join("keystore-fail.json");
        bind_ks(&fail_url, &fail_ks_path)?;
        // Seed an empty MLS state bound to `fail_url` so `mark-read` enters the DM lookup path.
        let fail_mls_path = sub.join("mls-fail.enc");
        {
            let lock = acquire_mls_state_lock(&fail_mls_path).map_err(std::io::Error::other)?;
            let mut loaded = load_or_init_mls_state(
                &fail_mls_path,
                pass.as_bytes(),
                &agt_id,
                &dev_id,
                &fail_url,
                &dev_signer,
                now,
                &lock,
            )
            .map_err(std::io::Error::other)?;
            loaded
                .persist_self_groups_locked(&BTreeMap::new(), pass.as_bytes(), now, &lock)
                .map_err(std::io::Error::other)?;
            drop(lock);
        }
        let fail_mr = run_hgy(
            &sub,
            &fail_url,
            &fail_ks_path,
            &fail_mls_path,
            &pass_file,
            None,
            &["--json", "feed", "mark-read", "extdm"],
        )
        .await?;
        assert!(
            !fail_mr.status.success(),
            "failed /v1/dms lookup for unmapped DM MUST fail clearly rather than skip silently"
        );
        let fail_err = String::from_utf8_lossy(&fail_mr.stderr);
        assert!(
            fail_err.contains("SERVICE_UNAVAILABLE"),
            "expected surfaced SERVICE_UNAVAILABLE error, got: {fail_err}"
        );
        let _ = stop_fail.send(());
        let _ = fail_tasks.join_next().await;
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
