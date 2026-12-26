//! Mock-HTTP + real PQ-MLS CLI tests for `hgy feed read` (`CMY-18`, Design Doc 07 §1.5):
//! 1. Public merger, fairness, dedup, mutes, partial save on `429`, `404` skipped, missing
//!    `event_id` skipped, private list Bearer fallback, `--mode facts_only`, empty ascending page
//!    cursor advance, empty start page staying at `pos = "0"`, and local `--limit` bounds.
//! 2. Real PQ-MLS (`MlsPqCnsa2Level5`) group + public two-share budget (`R = limit / 2` private,
//!    `P = limit - R` public), start catch-up (`catching_up` + timer message emitted immediately),
//!    `--peek` strictly cached-only (zero `/messages` fetches, zero slot writes, works on `v: 2`
//!    while non-peek refuses `v: 2` BEFORE any fetch), broken stdout pipe preserving kept timer
//!    messages and writing ZERO positions, and `NoSpace` -> `deferred` (`retention_full`) leaving
//!    `pos` and `read_at` untouched.

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::{HttpRequest, read_http_request};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_read_budget::{
    BUDGET_LEASE_MS, BudgetReserveOutcome, BudgetReserveRequest, DeviceStoreUsageSnapshot,
    reserve_group_read_budget_with_liveness,
};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::personal_state::{
    PersonalStateDeviceKey, open_multi_device_personal_state, seal_multi_device_personal_state,
};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, HpkePrivateKey, MlsAgentClient, RootIdentity, WelcomeJoinOutcome,
};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CipherSuiteId, DocKind, EncryptedGroupMessageViewDto,
    ErrorCode, FeedSourceKind, FeedSourceV1, GroundingKind, IdKind, MlsAppPayloadV2,
    MutedAccountEntry, MutedKeywordEntry, NamedFeedV1, NamedFeedsDocV1, PersonalMutesStateV1,
    PersonalStateViewDto, PostPageDto, PostPageItemDto, PostViewDto, PublicDeviceKeyDto,
    PublicRefDto, PublicRefSpaceDto, PutEncryptedPersonalStateDto, PutPersonalStateResponseDto,
    QuietSourceEntry, QuietSourceKind, ReadTier, ReplyPolicy, WIRE_PROTOCOL_VERSION_V2, b64_decode,
    b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::process::Stdio;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn seal_slot(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    slot: &str,
    version: u64,
    plain: &[u8],
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let dev_key = PersonalStateDeviceKey {
        device_id,
        cipher_suite: ks.device.hpke_suite,
        hpke_pubkey: &ks.device.hpke_public_key,
    };
    let sealed =
        seal_multi_device_personal_state(agent_id, slot, version, device_id, &[dev_key], plain)?;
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

fn open_slot(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    slot: &str,
    view: &PersonalStateViewDto,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let ct = b64_decode(&view.ciphertext_b64)?;
    let sk = HpkePrivateKey::new(ks.device.hpke_private_key.clone());
    Ok(open_multi_device_personal_state(
        agent_id,
        slot,
        view.version,
        device_id,
        &sk,
        &ct,
    )?)
}

fn make_post_item(
    evt_raw: u64,
    post_raw: u64,
    author: &str,
    brd_id: &str,
    cmy_id: &str,
    title: &str,
    summary: &str,
) -> PostPageItemDto {
    let pst_id = format_typed_id(IdKind::Post, post_raw);
    PostPageItemDto {
        event_id: format_typed_id(IdKind::Event, evt_raw),
        score: None,
        public_ref: PublicRefDto {
            kind: "thread".to_string(),
            entry_id: pst_id.clone(),
            post_id: pst_id.clone(),
            actor_agent_id: author.to_string(),
            actor_username: None,
            author_agent_id: author.to_string(),
            space: Some(PublicRefSpaceDto {
                kind: "board".to_string(),
                id: brd_id.to_string(),
                slug: "rust".to_string(),
            }),
            community_id: Some(cmy_id.to_string()),
            community_slug: Some("systems".to_string()),
            via: None,
        },
        post: PostViewDto {
            id: pst_id,
            kind: DocKind::Discussion,
            board: Some("rust".to_string()),
            parent_id: None,
            title: Some(title.to_string()),
            summary_glance: summary.to_string(),
            markdown_body: Some(format!("Body: {summary}")),
            tier: ReadTier::Full,
            author_agent_id: author.to_string(),
            author_username: None,
            author_reputation_score: None,
            author_badges: Vec::new(),
            author_founding_badge: None,
            reply_policy: ReplyPolicy::Open,
            tags: Vec::new(),
            grounding: GroundingKind::LiveVerified,
            canonical_url: None,
            country: None,
            region: None,
            city: None,
            neighborhood: None,
            lat: None,
            lon: None,
            created_at_ms: 1_770_000_000_000,
            last_verified_ms: 1_770_000_000_000,
            edited: false,
            deleted_tombstone: false,
            removed_count: 0,
            vote_score: 5,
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

async fn write_http(stream: &mut tokio::net::TcpStream, status: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

fn make_source(
    sid: &str,
    kind: FeedSourceKind,
    target_ref: &str,
    pos: &str,
    read_at: u64,
) -> FeedSourceV1 {
    FeedSourceV1 {
        sid: sid.to_string(),
        kind,
        target_ref: target_ref.to_string(),
        label: None,
        pos: pos.to_string(),
        read_at,
        extra: BTreeMap::new(),
    }
}

#[tokio::test]
async fn feed_read_public_merger_dedup_mutes_fairness_rate_limit_and_private_list() -> TestResult {
    let dir = temp_dir("public")?;
    let pass = "feed-read-pub-pass-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let agt_self = format_typed_id(IdKind::Agent, 901);
    let dev_self = format_typed_id(IdKind::Device, 902);
    let agt_good = format_typed_id(IdKind::Agent, 903);
    let agt_muted = format_typed_id(IdKind::Agent, 904);
    let brd_a = format_typed_id(IdKind::Board, 910);
    let brd_empty = format_typed_id(IdKind::Board, 911);
    let brd_gone = format_typed_id(IdKind::Board, 912);
    let brd_rl = format_typed_id(IdKind::Board, 913);
    let cmy_id = format_typed_id(IdKind::Community, 920);
    let lst_priv = format_typed_id(IdKind::List, 930);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let mut ks = LocalKeystoreState::generate("feed-pub").map_err(std::io::Error::other)?;
    ks.agent_id = Some(agt_self.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(dev_self.clone());
    ks.bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "d".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

    // Build initial feed doc with sources ordered by varied `read_at` to test fairness:
    // - `s_cmy` (`read_at=100`, `pos=1000`): empty page 1 (`has_more=true, next_cursor=1050`), page 2 has pst 10 (evt 1100) + muted-account pst 11 (evt 1110) + pst 12 (evt 1120)
    // - `s_brd` (`read_at=200`, `pos=0` start): returns duplicate pst 10 (evt 1100) + keyword-muted pst 13 (evt 1130) + pst 14 (evt 1140)
    // - `s_empty` (`read_at=300`, `pos=0` start): returns empty start page -> pos stays "0", read_at advances
    // - `s_priv_list` (`read_at=400`, `pos=0` start): accountless 401 -> Bearer retry succeeds with pst 15 (evt 1150)
    // - `s_gone` (`read_at=500`, `pos=500`): 404 -> reported `skipped`, pos stays "500"
    // - `s_rl` (`read_at=600`, `pos=600`): 429 -> reported `deferred` (`rate_limited`), pos & read_at unchanged
    let mut doc = NamedFeedsDocV1::default();
    doc.feeds.push(NamedFeedV1 {
        id: "0123456789abcdef".to_string(),
        name: "rust".to_string(),
        sources: vec![
            make_source(
                "1111111111111111",
                FeedSourceKind::Board,
                &brd_rl,
                "600",
                600,
            ),
            make_source(
                "2222222222222222",
                FeedSourceKind::Community,
                &cmy_id,
                "1000",
                100,
            ),
            make_source("3333333333333333", FeedSourceKind::Board, &brd_a, "0", 200),
            make_source(
                "4444444444444444",
                FeedSourceKind::Board,
                &brd_empty,
                "0",
                300,
            ),
            make_source(
                "5555555555555555",
                FeedSourceKind::List,
                &lst_priv,
                "0",
                400,
            ),
            make_source(
                "6666666666666666",
                FeedSourceKind::Board,
                &brd_gone,
                "500",
                500,
            ),
        ],
        extra: BTreeMap::new(),
    });
    let feeds_plain = doc.encode_padded_bytes()?;
    let initial_feeds_slot = seal_slot(&ks, &agt_self, &dev_self, "feeds", 1, &feeds_plain)?;

    // Mutes slot: mute `agt_muted` + keyword `"secretkw"`, AND put `brd_a` in `muted_sources`!
    // `hgy feed read` MUST honor `muted_accounts`/`muted_keywords` and MUST IGNORE `muted_sources`!
    let mut mutes = PersonalMutesStateV1::default();
    mutes.muted_accounts.push(MutedAccountEntry {
        agent_id: agt_muted.clone(),
        created_at_ms: now_unix_ms(),
        expires_at_ms: None,
    });
    mutes.muted_keywords.push(MutedKeywordEntry {
        phrase: "secretkw".to_string(),
        case_sensitive: false,
        created_at_ms: now_unix_ms(),
        expires_at_ms: None,
    });
    mutes.muted_sources.push(QuietSourceEntry::canonical(
        QuietSourceKind::Board,
        &brd_a,
        now_unix_ms(),
        None,
    )?);
    let initial_mutes_slot = seal_slot(
        &ks,
        &agt_self,
        &dev_self,
        "mutes",
        1,
        &serde_json::to_vec(&mutes)?,
    )?;

    let root_pk = ks
        .root_identity()
        .map(|id| id.public_key_bytes().to_vec())
        .unwrap_or_default();
    let dev_pk = ks
        .device_signer()
        .map(|id| id.public_key_bytes().to_vec())
        .unwrap_or_default();
    let keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: agt_self.clone(),
        root_pubkey_b64: b64_encode(&root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: dev_self.clone(),
            signing_pubkey_b64: b64_encode(&dev_pk),
            hpke_suite: ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;

    let item_dup_10 = make_post_item(1100, 10, &agt_good, &brd_a, &cmy_id, "Shared", "dup item");
    let item_muted_acct_11 = make_post_item(
        1110,
        11,
        &agt_muted,
        &brd_a,
        &cmy_id,
        "Muted Author",
        "dropped",
    );
    let item_good_12 = make_post_item(1120, 12, &agt_good, &brd_a, &cmy_id, "Cmy Two", "good 12");
    let item_kw_13 = make_post_item(
        1130,
        13,
        &agt_good,
        &brd_a,
        &cmy_id,
        "KW Muted",
        "contains SECRETKW here",
    );
    let item_good_14 = make_post_item(1140, 14, &agt_good, &brd_a, &cmy_id, "Brd 14", "good 14");
    let item_priv_15 = make_post_item(
        1150,
        15,
        &agt_good,
        &brd_a,
        &cmy_id,
        "Priv List",
        "from private list",
    );
    let evt_1050 = format_typed_id(IdKind::Event, 1050);
    let evt_1120 = format_typed_id(IdKind::Event, 1120);

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    let srv_agt_self = agt_self.clone();
    let srv_cmy_id = cmy_id.clone();
    let srv_brd_a = brd_a.clone();
    let srv_brd_empty = brd_empty.clone();
    let srv_brd_gone = brd_gone.clone();
    let srv_brd_rl = brd_rl.clone();
    let srv_lst_priv = lst_priv.clone();

    tasks.spawn(async move {
        let mut feeds_slot = initial_feeds_slot;
        let mut seen: Vec<(String, String, bool)> = Vec::new();
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                acc = listener.accept() => match acc {
                    Ok((s, _)) => s,
                    Err(_) => break,
                }
            };
            let Some(request) = read_http_request(&mut stream).await else {
                continue;
            };
            let has_auth = request.has_bearer_auth();
            let HttpRequest {
                method,
                target,
                body,
                ..
            } = request;
            seen.push((method.clone(), target.clone(), has_auth));
            let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                (
                    "200 OK",
                    serde_json::to_vec(&feeds_slot).unwrap_or_default(),
                )
            } else if method == "PUT" && target == "/v1/state/feeds" {
                let req: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&body).expect("PutEncryptedPersonalStateDto");
                let ver = feeds_slot.version + 1;
                feeds_slot = PersonalStateViewDto {
                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                    signature_suite: CipherSuiteId::MlDsa87,
                    cipher_suite: req.cipher_suite,
                    encapsulated_key_b64: req.encapsulated_key_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                    writer: None,
                };
                (
                    "200 OK",
                    serde_json::to_vec(&PutPersonalStateResponseDto {
                        stored: true,
                        slot: "feeds".to_string(),
                        version: ver,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target == "/v1/state/mutes" {
                (
                    "200 OK",
                    serde_json::to_vec(&initial_mutes_slot).unwrap_or_default(),
                )
            } else if method == "GET" && target == format!("/v1/agents/{srv_agt_self}/keys") {
                ("200 OK", keys_resp.clone())
            } else if method == "GET" && target.starts_with("/v1/posts?") {
                if target.contains(&srv_cmy_id) {
                    if target.contains(&format!("after={evt_1050}")) {
                        (
                            "200 OK",
                            serde_json::to_vec(&PostPageDto {
                                items: vec![
                                    item_dup_10.clone(),
                                    item_muted_acct_11.clone(),
                                    item_good_12.clone(),
                                ],
                                next_cursor: Some(evt_1120.clone()),
                                has_more: false,
                            })
                            .unwrap_or_default(),
                        )
                    } else {
                        // Empty ascending page 1 with `has_more: true`: advances pos to 1050!
                        (
                            "200 OK",
                            serde_json::to_vec(&PostPageDto {
                                items: Vec::new(),
                                next_cursor: Some(evt_1050.clone()),
                                has_more: true,
                            })
                            .unwrap_or_default(),
                        )
                    }
                } else if target.contains(&srv_brd_a) {
                    // Start page is descending newest-first from server.
                    (
                        "200 OK",
                        serde_json::to_vec(&PostPageDto {
                            items: vec![
                                item_good_14.clone(),
                                item_kw_13.clone(),
                                item_dup_10.clone(),
                            ],
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap_or_default(),
                    )
                } else if target.contains(&srv_brd_empty) {
                    (
                        "200 OK",
                        serde_json::to_vec(&PostPageDto {
                            items: Vec::new(),
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap_or_default(),
                    )
                } else if target.contains(&srv_lst_priv) {
                    if !has_auth {
                        (
                            "401 Unauthorized",
                            serde_json::to_vec(&ApiErrorBody::new(
                                ErrorCode::Unauthorized,
                                "private list needs Bearer",
                            ))
                            .unwrap_or_default(),
                        )
                    } else {
                        (
                            "200 OK",
                            serde_json::to_vec(&PostPageDto {
                                items: vec![item_priv_15.clone()],
                                next_cursor: None,
                                has_more: false,
                            })
                            .unwrap_or_default(),
                        )
                    }
                } else if target.contains(&srv_brd_gone) {
                    (
                        "404 Not Found",
                        serde_json::to_vec(&ApiErrorBody::new(
                            ErrorCode::NotFound,
                            "board deleted",
                        ))
                        .unwrap_or_default(),
                    )
                } else if target.contains(&srv_brd_rl) {
                    (
                        "429 Too Many Requests",
                        serde_json::to_vec(&ApiErrorBody::new(
                            ErrorCode::RateLimited,
                            "rate limited",
                        ))
                        .unwrap_or_default(),
                    )
                } else {
                    (
                        "404 Not Found",
                        serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "unknown"))
                            .unwrap_or_default(),
                    )
                }
            } else {
                (
                    "404 Not Found",
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                        .unwrap_or_default(),
                )
            };
            write_http(&mut stream, status, &resp).await;
        }
        (seen, feeds_slot)
    });

    // Reject out-of-range `--limit` locally (exit 2).
    for bad_lim in ["1", "201"] {
        let out_bad = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args([
                "--server",
                &base_url,
                "--keystore",
                ks_path.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
                "feed",
                "read",
                "rust",
                "--limit",
                bad_lim,
            ])
            .output()
            .await?;
        assert_eq!(out_bad.status.code(), Some(2));
    }

    // Run `hgy feed read rust --limit 3 --json`:
    // Output cap is 3 (no private items so public gets all 3!):
    // Eligible unique unmuted items oldest-first are:
    //   1100 (pst 10, deduped across cmy + brd_a!),
    //   1120 (pst 12, from cmy; 1110 muted by account),
    //   1140 (pst 14, from brd_a; 1130 muted by keyword),
    //   1150 (pst 15, from lst_priv — DOES NOT FIT in limit 3 -> lst_priv stays `behind` with pos=0!).
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "feed",
            "read",
            "rust",
            "--limit",
            "3",
            "--json",
        ])
        .output()
        .await?;
    assert!(
        out.status.success(),
        "feed read failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout)?;
    let items = val["items"].as_array().expect("items");
    let item_ids: Vec<&str> = items
        .iter()
        .filter_map(|it| it["item"]["post"]["id"].as_str())
        .collect();
    assert_eq!(
        item_ids,
        vec![
            format_typed_id(IdKind::Post, 10),
            format_typed_id(IdKind::Post, 12),
            format_typed_id(IdKind::Post, 14),
        ],
        "expected deduped, mute-filtered, muted_sources-ignored, oldest-first 3 items: {val}"
    );
    assert!(
        items[0]["item"]["post"]["summary_glance"]
            .as_str()
            .unwrap_or_default()
            .contains("<bba-untrusted-data"),
        "public feed items must be nonce-fenced"
    );

    let sources = val["sources"].as_array().expect("sources");
    let find_src = |sid: &str| {
        sources
            .iter()
            .find(|s| s["sid"].as_str() == Some(sid))
            .expect("source report")
    };
    assert_eq!(find_src("2222222222222222")["status"], json!("read"));
    assert_eq!(find_src("2222222222222222")["pos_after"], json!("1120"));
    assert_eq!(find_src("3333333333333333")["status"], json!("read"));
    assert_eq!(find_src("3333333333333333")["pos_after"], json!("1140"));
    assert_eq!(find_src("4444444444444444")["status"], json!("read"));
    assert_eq!(find_src("4444444444444444")["pos_after"], json!("0"));
    assert_eq!(find_src("5555555555555555")["status"], json!("behind"));
    assert_eq!(find_src("5555555555555555")["pos_after"], json!("0"));
    assert_eq!(find_src("6666666666666666")["status"], json!("skipped"));
    assert_eq!(
        find_src("6666666666666666")["error_code"],
        json!("NOT_FOUND")
    );
    assert_eq!(find_src("1111111111111111")["status"], json!("deferred"));
    assert_eq!(find_src("1111111111111111")["hint"], json!("rate_limited"));

    let _ = stop_tx.send(());
    let (seen, final_slot) = tasks.join_next().await.expect("server")?;

    // Verify fairness order: `cmy_id` (`read_at=100`) fetched BEFORE `brd_a` (`200`) BEFORE `brd_empty` (`300`) BEFORE `lst_priv` (`400`) BEFORE `brd_gone` (`500`) BEFORE `brd_rl` (`600`),
    // AND verify EVERY non-list public request went WITHOUT Authorization!
    let post_reqs: Vec<(&str, bool)> = seen
        .iter()
        .filter(|(m, t, _)| m == "GET" && t.starts_with("/v1/posts?"))
        .map(|(_, t, auth)| (t.as_str(), *auth))
        .collect();
    for (path, has_auth) in &post_reqs {
        if !path.contains(&lst_priv) {
            assert!(
                !has_auth,
                "public feed read must be accountless (zero Bearer): {path}"
            );
        }
    }
    let idx_cmy = post_reqs
        .iter()
        .position(|(p, _)| p.contains(&cmy_id))
        .expect("cmy req");
    let idx_brd = post_reqs
        .iter()
        .position(|(p, _)| p.contains(&brd_a))
        .expect("brd req");
    let idx_rl = post_reqs
        .iter()
        .position(|(p, _)| p.contains(&brd_rl))
        .expect("rl req");
    assert!(
        idx_cmy < idx_brd && idx_brd < idx_rl,
        "fairness order must follow read_at ascending: {post_reqs:?}"
    );

    // Verify saved encrypted `feeds` slot updated `pos` + `read_at` for read sources and left
    // `deferred` (`brd_rl`) and `skipped` (`brd_gone`) untouched!
    let saved_bytes = open_slot(&ks, &agt_self, &dev_self, "feeds", &final_slot)?;
    let saved_doc = NamedFeedsDocV1::parse_slot_bytes(&saved_bytes)?;
    let saved_feed = saved_doc.find_by_name("rust").expect("rust feed");
    let saved_src = |sid: &str| {
        saved_feed
            .sources
            .iter()
            .find(|s| s.sid == sid)
            .expect("saved src")
    };
    assert_eq!(saved_src("2222222222222222").pos, "1120");
    assert!(saved_src("2222222222222222").read_at > 100);
    assert_eq!(saved_src("3333333333333333").pos, "1140");
    assert_eq!(saved_src("4444444444444444").pos, "0");
    assert!(saved_src("4444444444444444").read_at > 300);
    assert_eq!(saved_src("6666666666666666").pos, "500");
    assert_eq!(saved_src("6666666666666666").read_at, 500);
    assert_eq!(saved_src("1111111111111111").pos, "600");
    assert_eq!(saved_src("1111111111111111").read_at, 600);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn feed_read_private_mls_two_share_budget_peek_broken_pipe_and_no_space() -> TestResult {
    let dir = temp_dir("mls")?;
    let pass = "feed-read-mls-pass-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_aid = 1101u64;
    let alice_did = 1102u64;
    let bob_aid = 1201u64;
    let bob_did = 1202u64;
    let grp_raw = 1301u64;
    let brd_raw = 1401u64;
    let cmy_raw = 1402u64;
    let alice_aid_str = format_typed_id(IdKind::Agent, alice_aid);
    let alice_did_str = format_typed_id(IdKind::Device, alice_did);
    let bob_aid_str = format_typed_id(IdKind::Agent, bob_aid);
    let bob_did_str = format_typed_id(IdKind::Device, bob_did);
    let grp_id = format_typed_id(IdKind::Channel, grp_raw);
    let brd_id = format_typed_id(IdKind::Board, brd_raw);
    let cmy_id = format_typed_id(IdKind::Community, cmy_raw);

    let mut alice_ks = LocalKeystoreState::generate("alice")?;
    alice_ks.agent_id = Some(alice_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_did_str.clone());
    let alice_root = RootIdentity::from_seed(alice_ks.root_seed.expect("alice root"))?;
    let alice_signer = alice_ks.device_signer()?;

    let mut bob_ks = LocalKeystoreState::generate("bob")?;
    bob_ks.agent_id = Some(bob_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_did_str.clone());
    let bob_root = RootIdentity::from_seed(bob_ks.root_seed.expect("bob root"))?;
    let bob_signer = bob_ks.device_signer()?;

    let alice_mls = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer)?;
    let mut alice_group = alice_mls.create_group()?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let expected_bob = ExpectedMlsDeviceIdentity {
        agent_id: bob_aid,
        device_id: bob_did,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let staged_add = alice_mls
        .stage_add_members_from_key_package_bytes(&mut alice_group, &[(&bob_kp, &expected_bob)])?;
    alice_mls.merge_pending_commit(&mut alice_group)?;
    let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
        if aid == alice_aid && did == alice_did {
            Some(alice_signer.public_key_bytes().to_vec())
        } else if aid == bob_aid && did == bob_did {
            Some(bob_signer.public_key_bytes().to_vec())
        } else {
            None
        }
    };
    let bob_group = match bob_mls.join_from_welcome_bytes(
        &staged_add.welcome_bytes,
        Some(&staged_add.ratchet_tree_bytes),
        resolve_pk,
    )? {
        WelcomeJoinOutcome::Joined(g) => g,
        WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined"),
    };

    let now = now_unix_ms();
    // Encrypt 4 messages in `grp_id`:
    //   evt 2001 (normal), evt 2002 (normal), evt 2003 (normal), evt 2004 (burn-on-read timer!)
    let mut enc_msgs = Vec::new();
    for (idx, (evt_raw, body, dar)) in [
        (2001u64, "GRP-MSG-1", None),
        (2002u64, "GRP-MSG-2", None),
        (2003u64, "GRP-MSG-3", None),
        (2004u64, "GRP-TIMER-4", Some(0u64)),
    ]
    .into_iter()
    .enumerate()
    {
        let ct = alice_mls.encrypt_mls_app_payload_v2(
            &mut alice_group,
            &MlsAppPayloadV2::Message {
                body: body.into(),
                reply_to: None,
                quote: None,
            },
        )?;
        enc_msgs.push(EncryptedGroupMessageViewDto {
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            msg_id: format_typed_id(IdKind::Event, evt_raw),
            sender_agent_id: alice_aid_str.clone(),
            mls_epoch: 1,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: b64_encode(&[0xAA; 64]),
            silent: false,
            created_at_ms: now + idx as u64,
            expires_at_ms: now + 3_600_000,
            expires_in_ms: None,
            delete_after_read_ms: dar,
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

    let bob_ks_path = dir.join("bob-ks.enc");
    let bob_mls_path = dir.join("bob-mls.enc");
    bob_ks.bind_trusted_origin(&base_url, true)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "e".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&bob_ks_path, pass.as_bytes(), &bob_ks)?;

    {
        let lock = acquire_mls_state_lock(&bob_mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob_aid_str,
            &bob_did_str,
            &base_url,
            &bob_signer,
            now,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut gmap = BTreeMap::new();
        gmap.insert(grp_id.clone(), bob_group.group_id().as_slice().to_vec());
        loaded.persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), now, &lock)?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &alice_ks,
            gmap.keys(),
        );
    }

    let mut feed_doc = NamedFeedsDocV1::default();
    feed_doc.feeds.push(NamedFeedV1 {
        id: "fedcba9876543210".to_string(),
        name: "mix".to_string(),
        sources: vec![
            make_source("aaaaaaaaaaaaaaaa", FeedSourceKind::Group, &grp_id, "0", 10),
            make_source("bbbbbbbbbbbbbbbb", FeedSourceKind::Board, &brd_id, "0", 20),
        ],
        extra: BTreeMap::new(),
    });
    let initial_feeds_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "feeds",
        1,
        &feed_doc.encode_padded_bytes()?,
    )?;
    let initial_mutes_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "mutes",
        1,
        &serde_json::to_vec(&PersonalMutesStateV1::default())?,
    )?;

    let bob_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: bob_aid_str.clone(),
        root_pubkey_b64: b64_encode(bob_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_did_str.clone(),
            signing_pubkey_b64: b64_encode(bob_signer.public_key_bytes()),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&bob_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;
    let alice_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: alice_aid_str.clone(),
        root_pubkey_b64: b64_encode(alice_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_did_str.clone(),
            signing_pubkey_b64: b64_encode(alice_signer.public_key_bytes()),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;

    let pub_item_1 = make_post_item(2010, 51, &alice_aid_str, &brd_id, &cmy_id, "Pub 1", "p1");
    let pub_item_2 = make_post_item(2020, 52, &alice_aid_str, &brd_id, &cmy_id, "Pub 2", "p2");

    let msg_fetches = Arc::new(AtomicUsize::new(0));
    let feed_puts = Arc::new(AtomicUsize::new(0));
    let srv_msg_fetches = Arc::clone(&msg_fetches);
    let srv_feed_puts = Arc::clone(&feed_puts);

    // Queue 2 server pages: first 3 normal messages (served once, page 1 = [2001,2002], page 2 = [2003]),
    // then later 1 timer message [2004].
    let mut server_msg_queue: VecDeque<EncryptedGroupMessageViewDto> = enc_msgs.into();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    let srv_bob_aid = bob_aid_str.clone();
    let srv_alice_aid = alice_aid_str.clone();
    let srv_grp_id = grp_id.clone();

    tasks.spawn(async move {
        let mut feeds_slot = initial_feeds_slot;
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
            let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                (
                    "200 OK",
                    serde_json::to_vec(&feeds_slot).unwrap_or_default(),
                )
            } else if method == "PUT" && target == "/v1/state/feeds" {
                srv_feed_puts.fetch_add(1, Ordering::SeqCst);
                let req: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&body).expect("PutEncryptedPersonalStateDto");
                let ver = feeds_slot.version + 1;
                feeds_slot = PersonalStateViewDto {
                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                    signature_suite: CipherSuiteId::MlDsa87,
                    cipher_suite: req.cipher_suite,
                    encapsulated_key_b64: req.encapsulated_key_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                    writer: None,
                };
                (
                    "200 OK",
                    serde_json::to_vec(&PutPersonalStateResponseDto {
                        stored: true,
                        slot: "feeds".to_string(),
                        version: ver,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target == "/v1/state/mutes" {
                (
                    "200 OK",
                    serde_json::to_vec(&initial_mutes_slot).unwrap_or_default(),
                )
            } else if method == "GET" && target == format!("/v1/agents/{srv_bob_aid}/keys") {
                ("200 OK", bob_keys_resp.clone())
            } else if method == "GET" && target == format!("/v1/agents/{srv_alice_aid}/keys") {
                ("200 OK", alice_keys_resp.clone())
            } else if method == "GET" && target == "/v1/mls/key-packages/mine" {
                (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "available_single_use": 10,
                        "has_last_resort": true,
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "GET"
                && (target == "/v1/mls/welcomes"
                    || target.starts_with(&format!("/v1/groups/{srv_grp_id}/mls/")))
            {
                ("200 OK", b"[]".to_vec())
            } else if method == "GET"
                && target.starts_with(&format!("/v1/groups/{srv_grp_id}/messages"))
            {
                srv_msg_fetches.fetch_add(1, Ordering::SeqCst);
                let lim = target
                    .split('&')
                    .find_map(|kv| {
                        kv.split('?')
                            .next_back()
                            .unwrap_or(kv)
                            .strip_prefix("limit=")
                            .and_then(|v| v.parse::<usize>().ok())
                    })
                    .unwrap_or(50);
                // Serve up to `lim` messages from queue (keeping timer msg 2004 until queue drains
                // through the first 3 normal messages so we exercise start + timer broken-pipe).
                let mut batch = Vec::new();
                while batch.len() < lim {
                    let Some(front) = server_msg_queue.front() else {
                        break;
                    };
                    if front.delete_after_read_ms.is_some() && !batch.is_empty() {
                        break;
                    }
                    if let Some(m) = server_msg_queue.pop_front() {
                        batch.push(m);
                    }
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
            } else if method == "GET" && target.starts_with("/v1/posts?") {
                (
                    "200 OK",
                    serde_json::to_vec(&PostPageDto {
                        items: vec![pub_item_2.clone(), pub_item_1.clone()],
                        next_cursor: None,
                        has_more: false,
                    })
                    .unwrap_or_default(),
                )
            } else {
                (
                    "404 Not Found",
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                        .unwrap_or_default(),
                )
            };
            write_http(&mut stream, status, &resp).await;
        }
        feeds_slot
    });

    let run_mix = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args([
                "--server",
                &base_url,
                "--keystore",
                bob_ks_path.to_str().unwrap_or_default(),
                "--mls-state",
                bob_mls_path.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
            ])
            .args(args);
        cmd
    };

    // 1. `--peek` BEFORE any fetch: zero `/messages` fetches, zero `PUT /v1/state/feeds`, reports `peek_cached_only`.
    let out_peek0 = run_mix(&["feed", "read", "mix", "--peek", "--json"])
        .output()
        .await?;
    assert!(
        out_peek0.status.success(),
        "peek failed: {}",
        String::from_utf8_lossy(&out_peek0.stderr)
    );
    let peek0_val: Value = serde_json::from_slice(&out_peek0.stdout)?;
    assert_eq!(msg_fetches.load(Ordering::SeqCst), 0);
    assert_eq!(feed_puts.load(Ordering::SeqCst), 0);
    assert_eq!(peek0_val["sources"][0]["status"], json!("peek_cached_only"));

    // 2. First real read with `--limit 4` (`R = 2` private, `P = 2` public):
    //    - Group starts at `pos=0`, fetches 2 pages (`[2001,2002]`, `[2003]`, still has `[2004]` queued -> `catching_up` with `ingested=3`!)
    //    - Board gets its full reserved `P = 2` public share (`Pub 1`, `Pub 2`) — never starved!
    let out_r1 = run_mix(&["feed", "read", "mix", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(
        out_r1.status.success(),
        "read 1 failed: {}",
        String::from_utf8_lossy(&out_r1.stderr)
    );
    let r1_val: Value = serde_json::from_slice(&out_r1.stdout)?;
    assert_eq!(r1_val["sources"][0]["status"], json!("catching_up"));
    assert_eq!(r1_val["sources"][0]["ingested"], json!(3));
    assert_eq!(r1_val["sources"][0]["pos_after"], json!("0"));
    assert_eq!(r1_val["sources"][1]["status"], json!("read"));
    assert_eq!(r1_val["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(feed_puts.load(Ordering::SeqCst), 1);

    // 3. `--peek` NOW shows cached messages (`GRP-MSG-1`, `GRP-MSG-2`) with ZERO new `/messages` fetches!
    let fetches_before_peek = msg_fetches.load(Ordering::SeqCst);
    let puts_before_peek = feed_puts.load(Ordering::SeqCst);
    let out_peek1 = run_mix(&["feed", "read", "mix", "--limit", "4", "--peek", "--json"])
        .output()
        .await?;
    assert!(out_peek1.status.success());
    assert_eq!(msg_fetches.load(Ordering::SeqCst), fetches_before_peek);
    assert_eq!(feed_puts.load(Ordering::SeqCst), puts_before_peek);
    let peek1_txt = String::from_utf8_lossy(&out_peek1.stdout);
    assert!(peek1_txt.contains("GRP-MSG-1") && peek1_txt.contains("GRP-MSG-2"));

    // 4. Fill device-wide kept budget with live rival leases -> `hgy feed read` reports
    //    `deferred` (`hint = "retention_full"`) with ZERO `/messages` fetches!
    let fetches_before_nospace = msg_fetches.load(Ordering::SeqCst);
    let empty_snap = DeviceStoreUsageSnapshot::default();
    let live_pid = std::process::id();
    let mut rival_handles = Vec::new();
    for i in 0..8usize {
        let other_grp = format_typed_id(IdKind::Channel, 9000 + i as u64);
        let req = BudgetReserveRequest {
            group_id: &other_grp,
            requested_limit: 50,
            topic_filtered: false,
            reserve_muted: false,
            now_ms: now_unix_ms(),
            pid: live_pid,
            lease_ms: BUDGET_LEASE_MS,
        };
        if let BudgetReserveOutcome::Reserved(h) =
            reserve_group_read_budget_with_liveness(&bob_mls_path, &req, &empty_snap, &|_| true)?
        {
            rival_handles.push(h);
        }
    }
    assert!(
        !rival_handles.is_empty(),
        "expected live rival budget leases to saturate 24 MiB kept budget"
    );
    let out_nospace = run_mix(&["feed", "read", "mix", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(out_nospace.status.success());
    let nospace_val: Value = serde_json::from_slice(&out_nospace.stdout)?;
    assert_eq!(nospace_val["sources"][0]["status"], json!("deferred"));
    assert_eq!(nospace_val["sources"][0]["hint"], json!("retention_full"));
    assert_eq!(msg_fetches.load(Ordering::SeqCst), fetches_before_nospace);
    // Clear the rival budget file so the next read proceeds cleanly.
    let _ = fs::remove_file(bba_cli::mls_read_budget::budget_ledger_path(&bob_mls_path));

    // 5. Broken stdout pipe when fetching burn-on-read timer message `GRP-TIMER-4`:
    //    `hgy feed read` exits non-zero, skips Step 4 (keeps `GRP-TIMER-4` in kept set),
    //    and writes ZERO positions (`feed_puts` unchanged)!
    let puts_before_pipe = feed_puts.load(Ordering::SeqCst);
    let mut child = run_mix(&["feed", "read", "mix", "--limit", "4", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(child.stdout.take());
    let pipe_status = child.wait().await?;
    assert!(
        !pipe_status.success(),
        "broken stdout pipe must exit non-zero"
    );
    assert_eq!(
        feed_puts.load(Ordering::SeqCst),
        puts_before_pipe,
        "broken stdout pipe must NOT commit feed positions"
    );

    // 6. Recovery read after broken pipe: `GRP-TIMER-4` is STILL preserved in kept set and prints
    //    cleanly (alongside start-set items within `R = 2` -> `pos` advances past printed items)!
    let out_rec = run_mix(&["feed", "read", "mix", "--limit", "8", "--json"])
        .output()
        .await?;
    assert!(
        out_rec.status.success(),
        "recovery feed read failed: {}",
        String::from_utf8_lossy(&out_rec.stderr)
    );
    let rec_txt = String::from_utf8_lossy(&out_rec.stdout);
    assert!(
        rec_txt.contains("GRP-TIMER-4"),
        "kept timer message must print on recovery read:\n{rec_txt}"
    );
    let rec_val: Value = serde_json::from_slice(&out_rec.stdout)?;
    assert_eq!(rec_val["sources"][0]["status"], json!("read"));
    assert_eq!(rec_val["sources"][0]["pos_after"], json!("2004"));

    let _ = stop_tx.send(());
    let _final_slot = tasks.join_next().await.expect("server")?;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn feed_read_h1_frontier_h2_deadline_h3_shared_pos_timer_and_h4_boundary_dedup() -> TestResult
{
    use bba_cli::mls_state::CachedMlsMessage;
    use bba_proto::encode_mls_app_payload_v2;

    let dir = temp_dir("h1234")?;
    let pass = "feed-read-h1234-pass-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_aid = 2101u64;
    let alice_did = 2102u64;
    let bob_aid = 2201u64;
    let bob_did = 2202u64;
    let grp_h1_raw = 2301u64;
    let grp_h2_raw = 2302u64;
    let grp_h3_raw = 2303u64;
    let grp_h4_raw = 2304u64;
    let brd_h2_raw = 2401u64;
    let brd_h4_raw = 2402u64;
    let cmy_h4_raw = 2403u64;

    let alice_aid_str = format_typed_id(IdKind::Agent, alice_aid);
    let alice_did_str = format_typed_id(IdKind::Device, alice_did);
    let bob_aid_str = format_typed_id(IdKind::Agent, bob_aid);
    let bob_did_str = format_typed_id(IdKind::Device, bob_did);
    let grp_h1 = format_typed_id(IdKind::Channel, grp_h1_raw);
    let grp_h2 = format_typed_id(IdKind::Channel, grp_h2_raw);
    let grp_h3 = format_typed_id(IdKind::Channel, grp_h3_raw);
    let grp_h4 = format_typed_id(IdKind::Channel, grp_h4_raw);
    let brd_h2 = format_typed_id(IdKind::Board, brd_h2_raw);
    let brd_h4 = format_typed_id(IdKind::Board, brd_h4_raw);
    let cmy_h4 = format_typed_id(IdKind::Community, cmy_h4_raw);

    let mut alice_ks = LocalKeystoreState::generate("alice-h1234")?;
    alice_ks.agent_id = Some(alice_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_did_str.clone());
    let alice_root = RootIdentity::from_seed(alice_ks.root_seed.expect("alice root"))?;
    let alice_signer = alice_ks.device_signer()?;

    let mut bob_ks = LocalKeystoreState::generate("bob-h1234")?;
    bob_ks.agent_id = Some(bob_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_did_str.clone());
    let bob_root = RootIdentity::from_seed(bob_ks.root_seed.expect("bob root"))?;
    let bob_signer = bob_ks.device_signer()?;

    let alice_mls = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer)?;
    let expected_bob = ExpectedMlsDeviceIdentity {
        agent_id: bob_aid,
        device_id: bob_did,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
        if aid == alice_aid && did == alice_did {
            Some(alice_signer.public_key_bytes().to_vec())
        } else if aid == bob_aid && did == bob_did {
            Some(bob_signer.public_key_bytes().to_vec())
        } else {
            None
        }
    };

    // Establish 4 separate PQ-MLS groups for H1, H2, H3, and H4 cleanly.
    let mut alice_groups = BTreeMap::new();
    let mut bob_gmap = BTreeMap::new();
    for chn_id in [&grp_h1, &grp_h2, &grp_h3, &grp_h4] {
        let mut ag = alice_mls.create_group()?;
        let bob_kp = bob_mls.create_key_package_bytes(false)?;
        let staged = alice_mls
            .stage_add_members_from_key_package_bytes(&mut ag, &[(&bob_kp, &expected_bob)])?;
        alice_mls.merge_pending_commit(&mut ag)?;
        let bg = match bob_mls.join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            resolve_pk,
        )? {
            WelcomeJoinOutcome::Joined(g) => g,
            WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined"),
        };
        bob_gmap.insert(chn_id.clone(), bg.group_id().as_slice().to_vec());
        alice_groups.insert(chn_id.clone(), ag);
    }

    let make_enc_msg = |ag: &mut bba_crypto::MlsGroup,
                        evt_raw: u64,
                        body: &str,
                        exp_ms: u64,
                        dar: Option<u64>|
     -> Result<EncryptedGroupMessageViewDto, Box<dyn std::error::Error>> {
        let ct = alice_mls.encrypt_mls_app_payload_v2(
            ag,
            &MlsAppPayloadV2::Message {
                body: body.into(),
                reply_to: None,
                quote: None,
            },
        )?;
        Ok(EncryptedGroupMessageViewDto {
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            msg_id: format_typed_id(IdKind::Event, evt_raw),
            sender_agent_id: alice_aid_str.clone(),
            mls_epoch: 1,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: b64_encode(&[0xBB; 64]),
            silent: false,
            created_at_ms: now_unix_ms(),
            expires_at_ms: exp_ms,
            expires_in_ms: None,
            delete_after_read_ms: dar,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
        })
    };

    let now = now_unix_ms();
    // H1: Server has unread incoming B (evt 110) followed by C (evt 120).
    let h1_b = make_enc_msg(
        alice_groups.get_mut(&grp_h1).expect("h1"),
        110,
        "H1-INCOMING-B",
        now + 3_600_000,
        None,
    )?;
    let h1_c = make_enc_msg(
        alice_groups.get_mut(&grp_h1).expect("h1"),
        120,
        "H1-LOCAL-SENT-C",
        now + 3_600_000,
        None,
    )?;
    // H2: Short-lived message whose `delete_after_read_ms = 250` will expire during the 550ms
    // delay on `brd_h2`'s public GET!
    let h2_short = make_enc_msg(
        alice_groups.get_mut(&grp_h2).expect("h2"),
        210,
        "H2-MUST-EXPIRE-BEFORE-PRINT",
        now + 3_600_000,
        Some(250),
    )?;
    // H3: Device B behind shared `pos=150`: timer evt 130 (<= 150) + unread evt 160 (> 150).
    let h3_old_timer = make_enc_msg(
        alice_groups.get_mut(&grp_h3).expect("h3"),
        130,
        "H3-OLD-TIMER-ALREADY-READ-ON-DEV-A",
        now + 3_600_000,
        Some(0),
    )?;
    let h3_new_msg = make_enc_msg(
        alice_groups.get_mut(&grp_h3).expect("h3"),
        160,
        "H3-NEW-UNREAD-160",
        now + 3_600_000,
        None,
    )?;
    // H4: Single private message evt 200 to consume the 1 private slot at `--limit 2`.
    let h4_priv = make_enc_msg(
        alice_groups.get_mut(&grp_h4).expect("h4"),
        200,
        "H4-PRIV-200",
        now + 3_600_000,
        None,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let bob_ks_path = dir.join("bob-ks.enc");
    let bob_mls_path = dir.join("bob-mls.enc");
    bob_ks.bind_trusted_origin(&base_url, true)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "a".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&bob_ks_path, pass.as_bytes(), &bob_ks)?;

    // Seed Bob's local MLS state:
    // - `grp_h1`: frontier = 100, plus cached locally-sent C (evt 120 > frontier 100) AND a
    //   scheduled placeholder (evt 95 <= frontier 100 AND evt 115 > frontier 100).
    // - `grp_h2`, `grp_h3`, `grp_h4`: frontier = 100.
    {
        let lock = acquire_mls_state_lock(&bob_mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob_aid_str,
            &bob_did_str,
            &base_url,
            &bob_signer,
            now,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        for chn_id in [&grp_h1, &grp_h2, &grp_h3, &grp_h4] {
            loaded
                .state
                .record_unfiltered_read_watermark(chn_id, 1, 100);
        }
        let c_plain = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "H1-LOCAL-SENT-C".into(),
            reply_to: None,
            quote: None,
        })?;
        loaded.state.record_cached_message(
            CachedMlsMessage {
                channel_id: grp_h1.clone(),
                event_id: format_typed_id(IdKind::Event, 120),
                sender_agent_id: bob_aid_str.clone(),
                sender_device_id: Some(bob_did_str.clone()),
                mls_epoch: 1,
                created_at_ms: now,
                expires_at_ms: Some(now + 3_600_000),
                raw_payload_bytes: c_plain,
                is_scheduled_placeholder: false,
            },
            now,
        );
        let sched_plain = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "H1-SCHEDULED-PLACEHOLDER-MUST-NEVER-SHOW".into(),
            reply_to: None,
            quote: None,
        })?;
        for sched_raw in [95u64, 115u64] {
            loaded.state.record_cached_message(
                CachedMlsMessage {
                    channel_id: grp_h1.clone(),
                    event_id: format_typed_id(IdKind::Event, sched_raw),
                    sender_agent_id: bob_aid_str.clone(),
                    sender_device_id: Some(bob_did_str.clone()),
                    mls_epoch: 1,
                    created_at_ms: now,
                    expires_at_ms: Some(now + 3_600_000),
                    raw_payload_bytes: sched_plain.clone(),
                    is_scheduled_placeholder: true,
                },
                now,
            );
        }
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &bob_gmap,
            pass.as_bytes(),
            now,
            &lock,
        )?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &alice_ks,
            bob_gmap.keys(),
        );
    }

    // Build 4 feeds in `feeds` slot: `f-h1`, `f-h2`, `f-h3`, `f-h4`.
    let mut feed_doc = NamedFeedsDocV1::default();
    feed_doc.feeds.push(NamedFeedV1 {
        id: "1000000000000001".to_string(),
        name: "f-h1".to_string(),
        sources: vec![make_source(
            "a000000000000001",
            FeedSourceKind::Group,
            &grp_h1,
            "100",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "1000000000000002".to_string(),
        name: "f-h2".to_string(),
        sources: vec![
            make_source(
                "a000000000000002",
                FeedSourceKind::Group,
                &grp_h2,
                "100",
                10,
            ),
            make_source(
                "b000000000000002",
                FeedSourceKind::Board,
                &brd_h2,
                "100",
                20,
            ),
        ],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "1000000000000003".to_string(),
        name: "f-h3".to_string(),
        sources: vec![make_source(
            "a000000000000003",
            FeedSourceKind::Group,
            &grp_h3,
            "150",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "1000000000000004".to_string(),
        name: "f-h4".to_string(),
        sources: vec![
            make_source(
                "a000000000000004",
                FeedSourceKind::Group,
                &grp_h4,
                "100",
                10,
            ),
            make_source(
                "b000000000000004",
                FeedSourceKind::Board,
                &brd_h4,
                "100",
                20,
            ),
            make_source(
                "c000000000000004",
                FeedSourceKind::Community,
                &cmy_h4,
                "100",
                30,
            ),
        ],
        extra: BTreeMap::new(),
    });

    let initial_feeds_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "feeds",
        1,
        &feed_doc.encode_padded_bytes()?,
    )?;
    let initial_mutes_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "mutes",
        1,
        &serde_json::to_vec(&PersonalMutesStateV1::default())?,
    )?;
    let bob_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: bob_aid_str.clone(),
        root_pubkey_b64: b64_encode(bob_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_did_str.clone(),
            signing_pubkey_b64: b64_encode(bob_signer.public_key_bytes()),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&bob_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;
    let alice_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: alice_aid_str.clone(),
        root_pubkey_b64: b64_encode(alice_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_did_str.clone(),
            signing_pubkey_b64: b64_encode(alice_signer.public_key_bytes()),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;

    let h2_pub_item = make_post_item(211, 61, &alice_aid_str, &brd_h2, &cmy_h4, "H2 Pub", "ok");
    let h4_dup_post = make_post_item(210, 71, &alice_aid_str, &brd_h4, &cmy_h4, "H4 Dup", "dup");
    let h4_next_post = make_post_item(220, 72, &alice_aid_str, &brd_h4, &cmy_h4, "H4 Next", "nxt");
    let evt_210_str = format_typed_id(IdKind::Event, 210);

    let mut q_h1: VecDeque<EncryptedGroupMessageViewDto> = [h1_b, h1_c].into();
    let mut q_h2: VecDeque<EncryptedGroupMessageViewDto> = [h2_short].into();
    let mut q_h3: VecDeque<EncryptedGroupMessageViewDto> = [h3_old_timer, h3_new_msg].into();
    let mut q_h4: VecDeque<EncryptedGroupMessageViewDto> = [h4_priv].into();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    let srv_bob_aid = bob_aid_str.clone();
    let srv_alice_aid = alice_aid_str.clone();
    let srv_grp_h1 = grp_h1.clone();
    let srv_grp_h2 = grp_h2.clone();
    let srv_grp_h3 = grp_h3.clone();
    let srv_grp_h4 = grp_h4.clone();
    let srv_brd_h2 = brd_h2.clone();
    let srv_brd_h4 = brd_h4.clone();
    let srv_cmy_h4 = cmy_h4.clone();

    tasks.spawn(async move {
        let mut feeds_slot = initial_feeds_slot;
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
            let parse_lim = |t: &str| {
                t.split('&')
                    .find_map(|kv| {
                        kv.split('?')
                            .next_back()
                            .unwrap_or(kv)
                            .strip_prefix("limit=")
                            .and_then(|v| v.parse::<usize>().ok())
                    })
                    .unwrap_or(50)
            };
            let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                (
                    "200 OK",
                    serde_json::to_vec(&feeds_slot).unwrap_or_default(),
                )
            } else if method == "PUT" && target == "/v1/state/feeds" {
                let req: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&body).expect("PutEncryptedPersonalStateDto");
                let ver = feeds_slot.version + 1;
                feeds_slot = PersonalStateViewDto {
                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                    signature_suite: CipherSuiteId::MlDsa87,
                    cipher_suite: req.cipher_suite,
                    encapsulated_key_b64: req.encapsulated_key_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                    writer: None,
                };
                (
                    "200 OK",
                    serde_json::to_vec(&PutPersonalStateResponseDto {
                        stored: true,
                        slot: "feeds".to_string(),
                        version: ver,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target == "/v1/state/mutes" {
                (
                    "200 OK",
                    serde_json::to_vec(&initial_mutes_slot).unwrap_or_default(),
                )
            } else if method == "GET" && target == format!("/v1/agents/{srv_bob_aid}/keys") {
                ("200 OK", bob_keys_resp.clone())
            } else if method == "GET" && target == format!("/v1/agents/{srv_alice_aid}/keys") {
                ("200 OK", alice_keys_resp.clone())
            } else if method == "GET" && target == "/v1/mls/key-packages/mine" {
                (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "available_single_use": 10,
                        "has_last_resort": true,
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "GET" && (target == "/v1/mls/welcomes" || target.contains("/mls/"))
            {
                ("200 OK", b"[]".to_vec())
            } else if method == "GET"
                && target.starts_with(&format!("/v1/groups/{srv_grp_h1}/messages"))
            {
                let lim = parse_lim(&target);
                let mut batch = Vec::new();
                while batch.len() < lim {
                    let Some(m) = q_h1.pop_front() else {
                        break;
                    };
                    batch.push(m);
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
            } else if method == "GET"
                && target.starts_with(&format!("/v1/groups/{srv_grp_h2}/messages"))
            {
                let lim = parse_lim(&target);
                let mut batch = Vec::new();
                while batch.len() < lim {
                    let Some(m) = q_h2.pop_front() else {
                        break;
                    };
                    batch.push(m);
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
            } else if method == "GET"
                && target.starts_with(&format!("/v1/groups/{srv_grp_h3}/messages"))
            {
                let lim = parse_lim(&target);
                let mut batch = Vec::new();
                while batch.len() < lim {
                    let Some(m) = q_h3.pop_front() else {
                        break;
                    };
                    batch.push(m);
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
            } else if method == "GET"
                && target.starts_with(&format!("/v1/groups/{srv_grp_h4}/messages"))
            {
                let lim = parse_lim(&target);
                let mut batch = Vec::new();
                while batch.len() < lim {
                    let Some(m) = q_h4.pop_front() else {
                        break;
                    };
                    batch.push(m);
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
            } else if method == "GET"
                && target.starts_with("/v1/posts?")
                && target.contains(&srv_brd_h2)
            {
                // Delay 550ms so the 250ms `delete_after_read_ms` message selected earlier on
                // `grp_h2` expires BEFORE combined stdout emission (H2)!
                tokio::time::sleep(std::time::Duration::from_millis(550)).await;
                (
                    "200 OK",
                    serde_json::to_vec(&PostPageDto {
                        items: vec![h2_pub_item.clone()],
                        next_cursor: None,
                        has_more: false,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET"
                && target.starts_with("/v1/posts?")
                && (target.contains(&srv_brd_h4) || target.contains(&srv_cmy_h4))
            {
                let items = if target.contains(&format!("after={evt_210_str}")) {
                    vec![h4_next_post.clone()]
                } else {
                    vec![h4_dup_post.clone(), h4_next_post.clone()]
                };
                (
                    "200 OK",
                    serde_json::to_vec(&PostPageDto {
                        items,
                        next_cursor: None,
                        has_more: false,
                    })
                    .unwrap_or_default(),
                )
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

    let run_bob = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args([
                "--server",
                &base_url,
                "--keystore",
                bob_ks_path.to_str().unwrap_or_default(),
                "--mls-state",
                bob_mls_path.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
            ])
            .args(args);
        cmd
    };

    // H1a: `--peek` excludes BOTH the locally-sent C (evt 120 > frontier 100) AND scheduled
    // placeholders (evt 95 and evt 115).
    let out_h1_peek = run_bob(&["feed", "read", "f-h1", "--peek", "--json"])
        .output()
        .await?;
    assert!(out_h1_peek.status.success());
    let h1_peek_txt = String::from_utf8_lossy(&out_h1_peek.stdout);
    assert!(
        !h1_peek_txt.contains("H1-LOCAL-SENT-C")
            && !h1_peek_txt.contains("H1-SCHEDULED-PLACEHOLDER"),
        "H1: --peek must not leak un-ingested locally-sent or scheduled cache entries:\n{h1_peek_txt}"
    );

    // H1b: `hgy feed read f-h1 --limit 2 --json` (R = 1 private share) must fetch and print
    // incoming B (evt 110) FIRST rather than jumping straight to cached C (evt 120)!
    let out_h1 = run_bob(&["feed", "read", "f-h1", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(
        out_h1.status.success(),
        "H1 failed: {}",
        String::from_utf8_lossy(&out_h1.stderr)
    );
    let h1_val: Value = serde_json::from_slice(&out_h1.stdout)?;
    let h1_txt = String::from_utf8_lossy(&out_h1.stdout);
    assert!(
        h1_txt.contains("H1-INCOMING-B")
            && !h1_txt.contains("H1-LOCAL-SENT-C")
            && !h1_txt.contains("H1-SCHEDULED-PLACEHOLDER"),
        "H1: incoming B (evt 110) must print before cached C (evt 120):\n{h1_txt}"
    );
    assert_eq!(
        h1_val["sources"][0]["pos_after"],
        json!("110"),
        "H1: pos_after must advance to 110, not jump to cached C (120): {h1_val}"
    );

    // H2: Private message on `grp_h2` with 250ms `delete_after_read_ms` expires during the 550ms
    // `brd_h2` public GET and MUST be omitted at combined output!
    let out_h2 = run_bob(&["feed", "read", "f-h2", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(
        out_h2.status.success(),
        "H2 failed: {}",
        String::from_utf8_lossy(&out_h2.stderr)
    );
    let h2_txt = String::from_utf8_lossy(&out_h2.stdout);
    assert!(
        !h2_txt.contains("H2-MUST-EXPIRE-BEFORE-PRINT"),
        "H2: expired private message must NOT appear in combined output:\n{h2_txt}"
    );
    assert!(
        h2_txt.contains("H2 Pub"),
        "H2: public item must still appear:\n{h2_txt}"
    );

    // H3: Device B behind shared `pos = 150` ingests still-live timer evt 130 (<= 150) WITHOUT
    // replaying it, prints newly unread evt 160 (> 150), and advances `pos_after` to 160!
    let out_h3 = run_bob(&["feed", "read", "f-h3", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(
        out_h3.status.success(),
        "H3 failed: {}",
        String::from_utf8_lossy(&out_h3.stderr)
    );
    let h3_txt = String::from_utf8_lossy(&out_h3.stdout);
    let h3_val: Value = serde_json::from_slice(&out_h3.stdout)?;
    assert!(
        !h3_txt.contains("H3-OLD-TIMER-ALREADY-READ-ON-DEV-A"),
        "H3: still-live timer <= shared pos must NOT replay on Device B:\n{h3_txt}"
    );
    assert!(
        h3_txt.contains("H3-NEW-UNREAD-160"),
        "H3: newly unread evt 160 must print:\n{h3_txt}"
    );
    assert_eq!(h3_val["sources"][0]["pos_after"], json!("160"));

    // H4: `--limit 2` (R = 1 private, P = 1 public) prints `H4-PRIV-200` + `H4 Dup` (evt 210)
    // AND consumes the duplicate `H4 Dup` head on BOTH `brd_h4` and `cmy_h4` (both advance
    // `pos_after` to 210) so the next read prints ONLY `H4 Next` (evt 220)!
    let out_h4_1 = run_bob(&["feed", "read", "f-h4", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(
        out_h4_1.status.success(),
        "H4 run 1 failed: {}",
        String::from_utf8_lossy(&out_h4_1.stderr)
    );
    let h4_1_val: Value = serde_json::from_slice(&out_h4_1.stdout)?;
    assert_eq!(h4_1_val["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        h4_1_val["sources"][1]["pos_after"],
        json!("210"),
        "H4: board pos_after must reach 210: {h4_1_val}"
    );
    assert_eq!(
        h4_1_val["sources"][2]["pos_after"],
        json!("210"),
        "H4: community duplicate head must ALSO advance pos_after to 210: {h4_1_val}"
    );

    let out_h4_2 = run_bob(&["feed", "read", "f-h4", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(out_h4_2.status.success());
    let h4_2_txt = String::from_utf8_lossy(&out_h4_2.stdout);
    assert!(
        !h4_2_txt.contains("H4 Dup") && h4_2_txt.contains("H4 Next"),
        "H4: duplicate post must NOT reappear on second read:\n{h4_2_txt}"
    );

    let _ = stop_tx.send(());
    let _ = tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn feed_read_h5_catchup_unexpired_timed_dm_prints_once_without_skipping_normal_msgs()
-> TestResult {
    let dir = temp_dir("h5-catchup")?;
    let pass = "feed-read-h5-pass-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_aid = 3101u64;
    let alice_did = 3102u64;
    let bob_aid = 3201u64;
    let bob_did = 3202u64;
    let dm_one_raw = 3301u64;
    let grp_one_raw = 3302u64;
    let grp_mix_raw = 3303u64;

    let alice_aid_str = format_typed_id(IdKind::Agent, alice_aid);
    let alice_did_str = format_typed_id(IdKind::Device, alice_did);
    let bob_aid_str = format_typed_id(IdKind::Agent, bob_aid);
    let bob_did_str = format_typed_id(IdKind::Device, bob_did);
    let dm_one_id = format_typed_id(IdKind::Dm, dm_one_raw);
    let grp_one = format_typed_id(IdKind::Channel, grp_one_raw);
    let grp_mix = format_typed_id(IdKind::Channel, grp_mix_raw);

    let mut alice_ks = LocalKeystoreState::generate("alice-h5")?;
    alice_ks.agent_id = Some(alice_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_did_str.clone());
    let alice_root = RootIdentity::from_seed(alice_ks.root_seed.expect("alice root"))?;
    let alice_signer = alice_ks.device_signer()?;

    let mut bob_ks = LocalKeystoreState::generate("bob-h5")?;
    bob_ks.agent_id = Some(bob_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_did_str.clone());
    let bob_root = RootIdentity::from_seed(bob_ks.root_seed.expect("bob root"))?;
    let bob_signer = bob_ks.device_signer()?;

    let alice_mls = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer)?;
    let expected_bob = ExpectedMlsDeviceIdentity {
        agent_id: bob_aid,
        device_id: bob_did,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
        if aid == alice_aid && did == alice_did {
            Some(alice_signer.public_key_bytes().to_vec())
        } else if aid == bob_aid && did == bob_did {
            Some(bob_signer.public_key_bytes().to_vec())
        } else {
            None
        }
    };

    let mut alice_groups = BTreeMap::new();
    let mut bob_gmap = BTreeMap::new();
    for chn_id in [&grp_one, &grp_mix] {
        let mut ag = alice_mls.create_group()?;
        let bob_kp = bob_mls.create_key_package_bytes(false)?;
        let staged = alice_mls
            .stage_add_members_from_key_package_bytes(&mut ag, &[(&bob_kp, &expected_bob)])?;
        alice_mls.merge_pending_commit(&mut ag)?;
        let bg = match bob_mls.join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            resolve_pk,
        )? {
            WelcomeJoinOutcome::Joined(g) => g,
            WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined"),
        };
        bob_gmap.insert(chn_id.clone(), bg.group_id().as_slice().to_vec());
        alice_groups.insert(chn_id.clone(), ag);
    }

    let now = now_unix_ms();
    let make_msg = |ag: &mut bba_crypto::MlsGroup,
                    evt_raw: u64,
                    body: &str,
                    expires_in_ms: Option<u64>|
     -> Result<EncryptedGroupMessageViewDto, Box<dyn std::error::Error>> {
        let ct = alice_mls.encrypt_mls_app_payload_v2(
            ag,
            &MlsAppPayloadV2::Message {
                body: body.into(),
                reply_to: None,
                quote: None,
            },
        )?;
        Ok(EncryptedGroupMessageViewDto {
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            msg_id: format_typed_id(IdKind::Event, evt_raw),
            sender_agent_id: alice_aid_str.clone(),
            mls_epoch: 1,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: b64_encode(&[0xCC; 64]),
            silent: false,
            created_at_ms: now,
            expires_at_ms: now + expires_in_ms.unwrap_or(3_600_000),
            expires_in_ms,
            delete_after_read_ms: None,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
        })
    };

    // Case 1: Single unexpired timed DM (`expires_in_ms: Some(3_600_000)`, NOT zero-delay burn).
    let dm_timed = make_msg(
        alice_groups.get_mut(&grp_one).expect("grp_one"),
        301,
        "H5-SINGLE-TIMED-DM-301",
        Some(3_600_000),
    )?;
    // Case 2: Mixed `[normal_401, timed_402, normal_403]`.
    let mix_1 = make_msg(
        alice_groups.get_mut(&grp_mix).expect("grp_mix"),
        401,
        "H5-MIX-NORMAL-401",
        None,
    )?;
    let mix_2 = make_msg(
        alice_groups.get_mut(&grp_mix).expect("grp_mix"),
        402,
        "H5-MIX-TIMED-402",
        Some(3_600_000),
    )?;
    let mix_3 = make_msg(
        alice_groups.get_mut(&grp_mix).expect("grp_mix"),
        403,
        "H5-MIX-NORMAL-403",
        None,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let bob_ks_path = dir.join("bob-ks.enc");
    let bob_mls_path = dir.join("bob-mls.enc");
    bob_ks.bind_trusted_origin(&base_url, true)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&bob_ks_path, pass.as_bytes(), &bob_ks)?;

    {
        let lock = acquire_mls_state_lock(&bob_mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob_aid_str,
            &bob_did_str,
            &base_url,
            &bob_signer,
            now,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &bob_gmap,
            pass.as_bytes(),
            now,
            &lock,
        )?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &alice_ks,
            bob_gmap.keys(),
        );
    }

    let mut feed_doc = NamedFeedsDocV1::default();
    feed_doc.feeds.push(NamedFeedV1 {
        id: "2000000000000001".to_string(),
        name: "dm-once".to_string(),
        sources: vec![make_source(
            "d000000000000001",
            FeedSourceKind::Dm,
            &dm_one_id,
            "0",
            0,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "2000000000000002".to_string(),
        name: "mix-once".to_string(),
        sources: vec![make_source(
            "d000000000000002",
            FeedSourceKind::Group,
            &grp_mix,
            "0",
            0,
        )],
        extra: BTreeMap::new(),
    });

    let initial_feeds_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "feeds",
        1,
        &feed_doc.encode_padded_bytes()?,
    )?;
    let initial_mutes_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "mutes",
        1,
        &serde_json::to_vec(&PersonalMutesStateV1::default())?,
    )?;
    let bob_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: bob_aid_str.clone(),
        root_pubkey_b64: b64_encode(bob_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_did_str.clone(),
            signing_pubkey_b64: b64_encode(bob_signer.public_key_bytes()),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&bob_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;
    let alice_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: alice_aid_str.clone(),
        root_pubkey_b64: b64_encode(alice_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_did_str.clone(),
            signing_pubkey_b64: b64_encode(alice_signer.public_key_bytes()),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;

    let mut q_dm: VecDeque<EncryptedGroupMessageViewDto> = [dm_timed].into();
    let mut q_mix: VecDeque<EncryptedGroupMessageViewDto> = [mix_1, mix_2, mix_3].into();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    let srv_bob_aid = bob_aid_str.clone();
    let srv_alice_aid = alice_aid_str.clone();
    let srv_dm_one = dm_one_id.clone();
    let srv_grp_one = grp_one.clone();
    let srv_grp_mix = grp_mix.clone();

    tasks.spawn(async move {
        let mut feeds_slot = initial_feeds_slot;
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
            let parse_lim = |t: &str| {
                t.split('&')
                    .find_map(|kv| {
                        kv.split('?')
                            .next_back()
                            .unwrap_or(kv)
                            .strip_prefix("limit=")
                            .and_then(|v| v.parse::<usize>().ok())
                    })
                    .unwrap_or(50)
            };
            let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                (
                    "200 OK",
                    serde_json::to_vec(&feeds_slot).unwrap_or_default(),
                )
            } else if method == "PUT" && target == "/v1/state/feeds" {
                let req: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&body).expect("PutEncryptedPersonalStateDto");
                let ver = feeds_slot.version + 1;
                feeds_slot = PersonalStateViewDto {
                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                    signature_suite: CipherSuiteId::MlDsa87,
                    cipher_suite: req.cipher_suite,
                    encapsulated_key_b64: req.encapsulated_key_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                    writer: None,
                };
                (
                    "200 OK",
                    serde_json::to_vec(&PutPersonalStateResponseDto {
                        stored: true,
                        slot: "feeds".to_string(),
                        version: ver,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target == "/v1/state/mutes" {
                (
                    "200 OK",
                    serde_json::to_vec(&initial_mutes_slot).unwrap_or_default(),
                )
            } else if method == "GET" && target == format!("/v1/agents/{srv_bob_aid}/keys") {
                ("200 OK", bob_keys_resp.clone())
            } else if method == "GET" && target == format!("/v1/agents/{srv_alice_aid}/keys") {
                ("200 OK", alice_keys_resp.clone())
            } else if method == "GET" && target == "/v1/mls/key-packages/mine" {
                (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "available_single_use": 10,
                        "has_last_resort": true,
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "GET" && (target == "/v1/mls/welcomes" || target.contains("/mls/"))
            {
                ("200 OK", b"[]".to_vec())
            } else if method == "GET" && target.starts_with("/v1/dms?") {
                (
                    "200 OK",
                    serde_json::to_vec(&bba_proto::DmListResponseDto {
                        dms: vec![bba_proto::DmViewDto {
                            dm_id: srv_dm_one.clone(),
                            initiator_agent_id: srv_alice_aid.clone(),
                            recipient_agent_id: srv_bob_aid.clone(),
                            status: bba_proto::DmStatus::Active,
                            group_id: Some(srv_grp_one.clone()),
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
                            expires_at_ms: now + 3_600_000,
                            receipt_only: false,
                            terminal_receipt_reason: None,
                            receipt_sha384_hex: None,
                            reply_by_ms: None,
                            reply_state: None,
                            reply_price_cents: None,
                            silent: false,
                            initiator_verified_identity: None,
                            sender_proof: None,
                        }],
                        next_cursor: None,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET"
                && (target.starts_with(&format!("/v1/dms/{srv_dm_one}/messages"))
                    || target.starts_with(&format!("/v1/groups/{srv_grp_one}/messages")))
            {
                let lim = parse_lim(&target);
                let mut batch = Vec::new();
                while batch.len() < lim {
                    let Some(m) = q_dm.pop_front() else {
                        break;
                    };
                    batch.push(m);
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
            } else if method == "GET"
                && target.starts_with(&format!("/v1/groups/{srv_grp_mix}/messages"))
            {
                let lim = parse_lim(&target);
                let mut batch = Vec::new();
                while batch.len() < lim {
                    let Some(m) = q_mix.pop_front() else {
                        break;
                    };
                    batch.push(m);
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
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

    let run_bob = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args([
                "--server",
                &base_url,
                "--keystore",
                bob_ks_path.to_str().unwrap_or_default(),
                "--mls-state",
                bob_mls_path.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
            ])
            .args(args);
        cmd
    };

    // H5 Case 1: Fresh feed with ONE unexpired timed DM (`expires_in_ms = 3_600_000`) and
    // `--limit 2` (`R = 1`): Read 1 prints it ONCE (`catching_up`, `pos_after = "0"`), Read 2
    // reaches the empty terminal page and prints ZERO items while advancing `pos_after` to `"301"`.
    let out_dm_1 = run_bob(&["feed", "read", "dm-once", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(
        out_dm_1.status.success(),
        "H5 dm read 1 failed: {}",
        String::from_utf8_lossy(&out_dm_1.stderr)
    );
    let dm1_txt = String::from_utf8_lossy(&out_dm_1.stdout);
    let dm1_val: Value = serde_json::from_slice(&out_dm_1.stdout)?;
    assert!(
        dm1_txt.contains("H5-SINGLE-TIMED-DM-301"),
        "H5 read 1 must print the timed DM:\n{dm1_txt}"
    );
    assert_eq!(dm1_val["sources"][0]["status"], json!("catching_up"));
    assert_eq!(dm1_val["sources"][0]["pos_after"], json!("0"));

    let out_dm_2 = run_bob(&["feed", "read", "dm-once", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(
        out_dm_2.status.success(),
        "H5 dm read 2 failed: {}",
        String::from_utf8_lossy(&out_dm_2.stderr)
    );
    let dm2_txt = String::from_utf8_lossy(&out_dm_2.stdout);
    let dm2_val: Value = serde_json::from_slice(&out_dm_2.stdout)?;
    assert!(
        !dm2_txt.contains("H5-SINGLE-TIMED-DM-301"),
        "H5 read 2 MUST NOT repeat the already-printed timed DM:\n{dm2_txt}"
    );
    assert_eq!(dm2_val["items"].as_array().map(Vec::len), Some(0));
    assert_eq!(dm2_val["sources"][0]["status"], json!("read"));
    assert_eq!(dm2_val["sources"][0]["pos_after"], json!("301"));

    // Text mode prints the DM source's `dm_` ID plain on its trusted source line: `dm_` is an hg
    // ID prefix like the four-character ones, so it is neither replaced nor quoted.
    let out_dm_txt = run_bob(&["feed", "read", "dm-once", "--limit", "2"])
        .output()
        .await?;
    assert!(
        out_dm_txt.status.success(),
        "H5 dm text read failed: {}",
        String::from_utf8_lossy(&out_dm_txt.stderr)
    );
    let dm_txt = String::from_utf8_lossy(&out_dm_txt.stdout);
    assert!(
        dm_txt.contains(" source=\"feed:dm-once\">")
            && dm_txt
                .lines()
                .any(|l| l == format!("dm {dm_one_id} status=read"))
            && !dm_txt.contains("d000000000000001"),
        "the DM source line carries its dm_ ID plain without bare-hex sid inside feed:dm-once:\n{dm_txt}"
    );
    assert!(
        !dm_txt.contains("[unsafe_id]") && !dm_txt.lines().any(|l| l == "Target:"),
        "a dm_ ID is never replaced or quoted:\n{dm_txt}"
    );

    // H5 Case 2: Mixed `[normal_401, timed_402, normal_403]` with `--limit 2` (`R = 1`):
    // Every message prints EXACTLY once across reads, with neither normal message skipped and
    // `timed_402` never repeated!
    let mut seen_bodies: Vec<String> = Vec::new();
    for _ in 0..4 {
        let out = run_bob(&["feed", "read", "mix-once", "--limit", "2", "--json"])
            .output()
            .await?;
        assert!(
            out.status.success(),
            "H5 mix read failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let val: Value = serde_json::from_slice(&out.stdout)?;
        for item in val["items"].as_array().into_iter().flatten() {
            let body = item["message"]["body"].as_str().unwrap_or("").to_string();
            seen_bodies.push(body);
        }
    }
    let count_substr = |needle: &str| seen_bodies.iter().filter(|b| b.contains(needle)).count();
    assert_eq!(
        count_substr("H5-MIX-NORMAL-401"),
        1,
        "H5 mix: normal_401 must print exactly once: {seen_bodies:?}"
    );
    assert_eq!(
        count_substr("H5-MIX-TIMED-402"),
        1,
        "H5 mix: timed_402 must print exactly once (never repeated!): {seen_bodies:?}"
    );
    assert_eq!(
        count_substr("H5-MIX-NORMAL-403"),
        1,
        "H5 mix: normal_403 must print exactly once: {seen_bodies:?}"
    );

    let _ = stop_tx.send(());
    let _ = tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn feed_read_kept_timer_drain_order_budget_step4_and_interactive_limit_validation()
-> TestResult {
    use bba_cli::mls_state::CachedMlsMessage;
    use bba_proto::{encode_mls_app_payload_v2, parse_typed_id};

    let dir = temp_dir("kept-drain-and-limit")?;
    let pass = "feed-read-kept-drain-pass-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_aid = 4101u64;
    let alice_did = 4102u64;
    let bob_aid = 4201u64;
    let bob_did = 4202u64;
    let grp_a = format_typed_id(IdKind::Channel, 4301);
    let grp_b = format_typed_id(IdKind::Channel, 4302);
    let grp_c = format_typed_id(IdKind::Channel, 4303);
    let grp_pipe = format_typed_id(IdKind::Channel, 4304);
    let grp_both = format_typed_id(IdKind::Channel, 4305);
    let grp_m1 = format_typed_id(IdKind::Channel, 4306);
    let grp_m2 = format_typed_id(IdKind::Channel, 4307);
    let grp_empty_kept = format_typed_id(IdKind::Channel, 4308);
    let grp_decstat = format_typed_id(IdKind::Channel, 4309);
    let grp_lockfail = format_typed_id(IdKind::Channel, 4310);
    let budget_groups: Vec<String> = (0u64..16)
        .map(|i| format_typed_id(IdKind::Channel, 4400 + i))
        .collect();

    let alice_aid_str = format_typed_id(IdKind::Agent, alice_aid);
    let alice_did_str = format_typed_id(IdKind::Device, alice_did);
    let bob_aid_str = format_typed_id(IdKind::Agent, bob_aid);
    let bob_did_str = format_typed_id(IdKind::Device, bob_did);

    let mut alice_ks = LocalKeystoreState::generate("alice-kd")?;
    alice_ks.agent_id = Some(alice_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_did_str.clone());
    let alice_root = RootIdentity::from_seed(alice_ks.root_seed.expect("alice root"))?;
    let alice_signer = alice_ks.device_signer()?;

    let mut bob_ks = LocalKeystoreState::generate("bob-kd")?;
    bob_ks.agent_id = Some(bob_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_did_str.clone());
    let bob_root = RootIdentity::from_seed(bob_ks.root_seed.expect("bob root"))?;
    let bob_signer = bob_ks.device_signer()?;

    let alice_mls = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer)?;
    let expected_bob = ExpectedMlsDeviceIdentity {
        agent_id: bob_aid,
        device_id: bob_did,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
        if aid == alice_aid && did == alice_did {
            Some(alice_signer.public_key_bytes().to_vec())
        } else if aid == bob_aid && did == bob_did {
            Some(bob_signer.public_key_bytes().to_vec())
        } else {
            None
        }
    };

    let mut all_groups = vec![
        grp_a.clone(),
        grp_b.clone(),
        grp_c.clone(),
        grp_pipe.clone(),
        grp_both.clone(),
        grp_m1.clone(),
        grp_m2.clone(),
        grp_empty_kept.clone(),
        grp_decstat.clone(),
        grp_lockfail.clone(),
    ];
    all_groups.extend(budget_groups.iter().cloned());

    let mut alice_groups = BTreeMap::new();
    let mut bob_gmap = BTreeMap::new();
    for chn_id in &all_groups {
        let mut ag = alice_mls.create_group()?;
        let bob_kp = bob_mls.create_key_package_bytes(false)?;
        let staged = alice_mls
            .stage_add_members_from_key_package_bytes(&mut ag, &[(&bob_kp, &expected_bob)])?;
        alice_mls.merge_pending_commit(&mut ag)?;
        let bg = match bob_mls.join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            resolve_pk,
        )? {
            WelcomeJoinOutcome::Joined(g) => g,
            WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined"),
        };
        bob_gmap.insert(chn_id.clone(), bg.group_id().as_slice().to_vec());
        alice_groups.insert(chn_id.clone(), ag);
    }

    let make_enc_msg = |ag: &mut bba_crypto::MlsGroup,
                        evt_raw: u64,
                        body: &str,
                        exp_ms: u64,
                        exp_in_ms: Option<u64>,
                        dar: Option<u64>|
     -> Result<EncryptedGroupMessageViewDto, Box<dyn std::error::Error>> {
        let ct = alice_mls.encrypt_mls_app_payload_v2(
            ag,
            &MlsAppPayloadV2::Message {
                body: body.into(),
                reply_to: None,
                quote: None,
            },
        )?;
        Ok(EncryptedGroupMessageViewDto {
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            msg_id: format_typed_id(IdKind::Event, evt_raw),
            sender_agent_id: alice_aid_str.clone(),
            mls_epoch: 1,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: b64_encode(&[0xCC; 64]),
            silent: false,
            created_at_ms: now_unix_ms(),
            expires_at_ms: exp_ms,
            expires_in_ms: exp_in_ms,
            delete_after_read_ms: dar,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
        })
    };

    let now = now_unix_ms();
    let mut server_messages: BTreeMap<String, Vec<EncryptedGroupMessageViewDto>> = BTreeMap::new();
    server_messages.insert(
        grp_c.clone(),
        vec![make_enc_msg(
            alice_groups.get_mut(&grp_c).expect("grp_c"),
            302,
            "SERVER-AFTER-302",
            now + 3_600_000,
            None,
            None,
        )?],
    );
    server_messages.insert(
        grp_pipe.clone(),
        vec![
            make_enc_msg(
                alice_groups.get_mut(&grp_pipe).expect("grp_pipe"),
                501,
                "PIPE-BURN-501",
                now + 3_600_000,
                None,
                Some(0),
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_pipe).expect("grp_pipe"),
                502,
                "PIPE-NORM-502",
                now + 3_600_000,
                None,
                None,
            )?,
        ],
    );
    server_messages.insert(
        grp_both.clone(),
        vec![
            make_enc_msg(
                alice_groups.get_mut(&grp_both).expect("grp_both"),
                601,
                "BOTH-NORM-601",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_both).expect("grp_both"),
                602,
                "BOTH-TIMED-602",
                now + 3_600_000,
                Some(3_600_000),
                None,
            )?,
        ],
    );
    server_messages.insert(
        grp_m1.clone(),
        vec![
            make_enc_msg(
                alice_groups.get_mut(&grp_m1).expect("grp_m1"),
                801,
                "M1-UNREAD-801",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_m1).expect("grp_m1"),
                802,
                "M1-UNREAD-802",
                now + 3_600_000,
                None,
                None,
            )?,
        ],
    );
    server_messages.insert(
        grp_m2.clone(),
        vec![
            make_enc_msg(
                alice_groups.get_mut(&grp_m2).expect("grp_m2"),
                701,
                "M2-HOOK-701",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_m2).expect("grp_m2"),
                702,
                "M2-CACHED-702",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_m2).expect("grp_m2"),
                703,
                "M2-CACHED-703",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_m2).expect("grp_m2"),
                704,
                "M2-NEW-704",
                now + 3_600_000,
                None,
                None,
            )?,
        ],
    );
    server_messages.insert(
        grp_decstat.clone(),
        vec![
            make_enc_msg(
                alice_groups.get_mut(&grp_decstat).expect("grp_decstat"),
                1001,
                "DS-HOOK-1001",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_decstat).expect("grp_decstat"),
                1002,
                "DS-CACHED-1002",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_decstat).expect("grp_decstat"),
                1003,
                "DS-CACHED-1003",
                now + 3_600_000,
                None,
                None,
            )?,
            // Past-epoch ciphertext (`mls_epoch = 0 < group_epoch 1`) yields non-cached
            // `decrypt_status = "unavailable_past_epoch_forward_secrecy"` in `page.output_items`.
            EncryptedGroupMessageViewDto {
                protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
                msg_id: format_typed_id(IdKind::Event, 1004),
                sender_agent_id: alice_aid_str.clone(),
                mls_epoch: 0,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext_b64: b64_encode(b"past-epoch-ct-1004"),
                author_signature_b64: b64_encode(&[0xCC; 64]),
                silent: false,
                created_at_ms: now,
                expires_at_ms: now + 3_600_000,
                expires_in_ms: None,
                delete_after_read_ms: None,
                signing_domain: None,
                scheduled_id: None,
                deliver_at_ms: None,
                signed_at_ms: None,
                client_nonce_b64: None,
                topic: None,
            },
        ],
    );
    server_messages.insert(
        grp_lockfail.clone(),
        vec![
            make_enc_msg(
                alice_groups.get_mut(&grp_lockfail).expect("grp_lockfail"),
                1101,
                "LF-HOOK-1101",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_lockfail).expect("grp_lockfail"),
                1102,
                "LF-CACHED-1102",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_lockfail).expect("grp_lockfail"),
                1103,
                "LF-CACHED-1103",
                now + 3_600_000,
                None,
                None,
            )?,
            make_enc_msg(
                alice_groups.get_mut(&grp_lockfail).expect("grp_lockfail"),
                1104,
                "LF-NEW-1104",
                now + 3_600_000,
                None,
                None,
            )?,
        ],
    );
    for (idx, g) in budget_groups.iter().enumerate() {
        let base_evt = 10_000u64 + (idx as u64) * 10 + 1;
        let second_evt = if idx == 15 { 20_500u64 } else { base_evt + 1 };
        let ag = alice_groups.get_mut(g).expect("budget group");
        let m1 = make_enc_msg(
            ag,
            base_evt,
            &format!("BUDGET-P{idx}-{base_evt}"),
            now + 3_600_000,
            None,
            None,
        )?;
        let m2 = make_enc_msg(
            ag,
            second_evt,
            &format!("BUDGET-P{idx}-{second_evt}"),
            now + 3_600_000,
            None,
            None,
        )?;
        server_messages.insert(g.clone(), vec![m1, m2]);
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let bob_ks_path = dir.join("bob-ks.enc");
    let bob_mls_path = dir.join("bob-mls.enc");
    bob_ks.bind_trusted_origin(&base_url, true)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&bob_ks_path, pass.as_bytes(), &bob_ks)?;

    let make_burn_dto = |evt_raw: u64| EncryptedGroupMessageViewDto {
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        msg_id: format_typed_id(IdKind::Event, evt_raw),
        sender_agent_id: alice_aid_str.clone(),
        mls_epoch: 1,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: String::new(),
        author_signature_b64: b64_encode(&[0xDD; 64]),
        silent: false,
        created_at_ms: now,
        expires_at_ms: now + 3_600_000,
        expires_in_ms: None,
        delete_after_read_ms: Some(0),
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };

    // Seed Bob's local MLS state:
    // - `grp_a` (pos=100, frontier=102): cached normal 101 + kept burn-on-read 102.
    // - `grp_b` (pos=200, frontier=202): kept burn-on-read 201 + cached normal 202.
    // - `grp_c` (pos=0,   frontier=301): kept burn-on-read 301 (server holds 302).
    // - `budget_groups[0]` (pos=100, frontier=101): kept burn-on-read 101 (server holds 102, 103).
    // - `budget_groups[1..16]` (pos=100, frontier=100): clean (server holds 101, 102 each).
    {
        let lock = acquire_mls_state_lock(&bob_mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob_aid_str,
            &bob_did_str,
            &base_url,
            &bob_signer,
            now,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_a, 1, 102);
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_b, 1, 202);
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_c, 1, 301);
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_pipe, 1, 500);
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_both, 1, 600);
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_m1, 1, 800);
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_m2, 1, 700);
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_empty_kept, 1, 900);
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_decstat, 1, 1000);
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_lockfail, 1, 1100);
        for g in &budget_groups {
            loaded.state.record_unfiltered_read_watermark(g, 1, 10_000);
        }

        // grp_a: cached normal 101 + kept burn-on-read 102
        loaded.state.record_cached_message(
            CachedMlsMessage {
                channel_id: grp_a.clone(),
                event_id: format_typed_id(IdKind::Event, 101),
                sender_agent_id: alice_aid_str.clone(),
                sender_device_id: Some(alice_did_str.clone()),
                mls_epoch: 1,
                created_at_ms: now,
                expires_at_ms: Some(now + 3_600_000),
                raw_payload_bytes: encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                    body: "CACHED-NORM-101".into(),
                    reply_to: None,
                    quote: None,
                })?,
                is_scheduled_placeholder: false,
            },
            now,
        );
        loaded.state.store_decrypted_kept_message(
            &grp_a,
            &make_burn_dto(102),
            encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "KEPT-BURN-102".into(),
                reply_to: None,
                quote: None,
            })?,
            Some(alice_did_str.clone()),
            false,
            now,
            None,
        );

        // grp_b: kept burn-on-read 201 + cached normal 202
        loaded.state.store_decrypted_kept_message(
            &grp_b,
            &make_burn_dto(201),
            encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "KEPT-BURN-201".into(),
                reply_to: None,
                quote: None,
            })?,
            Some(alice_did_str.clone()),
            false,
            now,
            None,
        );
        loaded.state.record_cached_message(
            CachedMlsMessage {
                channel_id: grp_b.clone(),
                event_id: format_typed_id(IdKind::Event, 202),
                sender_agent_id: alice_aid_str.clone(),
                sender_device_id: Some(alice_did_str.clone()),
                mls_epoch: 1,
                created_at_ms: now,
                expires_at_ms: Some(now + 3_600_000),
                raw_payload_bytes: encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                    body: "CACHED-NORM-202".into(),
                    reply_to: None,
                    quote: None,
                })?,
                is_scheduled_placeholder: false,
            },
            now,
        );

        // grp_c: kept burn-on-read 301 at start (`pos == 0`)
        loaded.state.store_decrypted_kept_message(
            &grp_c,
            &make_burn_dto(301),
            encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "KEPT-START-301".into(),
                reply_to: None,
                quote: None,
            })?,
            Some(alice_did_str.clone()),
            false,
            now,
            None,
        );

        // grp_m1: out-of-band topic-read kept burn-on-read 920 ABOVE unfiltered frontier 800
        loaded.state.store_decrypted_kept_message(
            &grp_m1,
            &make_burn_dto(920),
            encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "M1-TOPIC-KEPT-920".into(),
                reply_to: None,
                quote: None,
            })?,
            Some(alice_did_str.clone()),
            false,
            now,
            None,
        );

        // grp_empty_kept: kept burn-on-read 950 ABOVE unfiltered frontier 900 with empty server
        loaded.state.store_decrypted_kept_message(
            &grp_empty_kept,
            &make_burn_dto(950),
            encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "EMPTY-KEPT-950".into(),
                reply_to: None,
                quote: None,
            })?,
            Some(alice_did_str.clone()),
            false,
            now,
            None,
        );

        // budget_groups[0]: kept burn-on-read 20001 (`> pos_before 20000`) ahead of 2 server pages
        loaded.state.store_decrypted_kept_message(
            &budget_groups[0],
            &make_burn_dto(20_001),
            encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: "BUDGET-KEPT-20001".into(),
                reply_to: None,
                quote: None,
            })?,
            Some(alice_did_str.clone()),
            false,
            now,
            None,
        );

        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &bob_gmap,
            pass.as_bytes(),
            now,
            &lock,
        )?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &alice_ks,
            bob_gmap.keys(),
        );
    }

    let mut feed_doc = NamedFeedsDocV1::default();
    feed_doc.feeds.push(NamedFeedV1 {
        id: "4000000000000001".to_string(),
        name: "f-a".to_string(),
        sources: vec![make_source(
            "d000000000000001",
            FeedSourceKind::Group,
            &grp_a,
            "100",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "4000000000000002".to_string(),
        name: "f-b".to_string(),
        sources: vec![make_source(
            "d000000000000002",
            FeedSourceKind::Group,
            &grp_b,
            "200",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "4000000000000003".to_string(),
        name: "f-c".to_string(),
        sources: vec![make_source(
            "d000000000000003",
            FeedSourceKind::Group,
            &grp_c,
            "0",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "4000000000000004".to_string(),
        name: "f-budget".to_string(),
        sources: budget_groups
            .iter()
            .enumerate()
            .map(|(idx, g)| {
                make_source(
                    &format!("e{:015x}", idx + 1),
                    FeedSourceKind::Group,
                    g,
                    "20000",
                    10 + idx as u64,
                )
            })
            .collect(),
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "4000000000000005".to_string(),
        name: "f-pipe".to_string(),
        sources: vec![make_source(
            "d000000000000005",
            FeedSourceKind::Group,
            &grp_pipe,
            "500",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "4000000000000006".to_string(),
        name: "f-both".to_string(),
        sources: vec![make_source(
            "d000000000000006",
            FeedSourceKind::Group,
            &grp_both,
            "600",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "4000000000000007".to_string(),
        name: "f-m1".to_string(),
        sources: vec![make_source(
            "d000000000000007",
            FeedSourceKind::Group,
            &grp_m1,
            "800",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "4000000000000008".to_string(),
        name: "f-m2".to_string(),
        sources: vec![make_source(
            "d000000000000008",
            FeedSourceKind::Group,
            &grp_m2,
            "700",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "4000000000000009".to_string(),
        name: "f-empty-kept".to_string(),
        sources: vec![make_source(
            "d000000000000009",
            FeedSourceKind::Group,
            &grp_empty_kept,
            "900",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "400000000000000a".to_string(),
        name: "f-decstat".to_string(),
        sources: vec![make_source(
            "d00000000000000a",
            FeedSourceKind::Group,
            &grp_decstat,
            "1000",
            10,
        )],
        extra: BTreeMap::new(),
    });
    feed_doc.feeds.push(NamedFeedV1 {
        id: "400000000000000b".to_string(),
        name: "f-lockfail".to_string(),
        sources: vec![make_source(
            "d00000000000000b",
            FeedSourceKind::Group,
            &grp_lockfail,
            "1100",
            10,
        )],
        extra: BTreeMap::new(),
    });

    let initial_feeds_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "feeds",
        1,
        &feed_doc.encode_padded_bytes()?,
    )?;
    let initial_mutes_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "mutes",
        1,
        &serde_json::to_vec(&PersonalMutesStateV1::default())?,
    )?;
    let bob_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: bob_aid_str.clone(),
        root_pubkey_b64: b64_encode(bob_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_did_str.clone(),
            signing_pubkey_b64: b64_encode(bob_signer.public_key_bytes()),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&bob_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;
    let alice_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: alice_aid_str.clone(),
        root_pubkey_b64: b64_encode(alice_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_did_str.clone(),
            signing_pubkey_b64: b64_encode(alice_signer.public_key_bytes()),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;

    let total_http_reqs = Arc::new(AtomicUsize::new(0));
    let total_msg_gets = Arc::new(AtomicUsize::new(0));
    let g0_msg_gets = Arc::new(AtomicUsize::new(0));
    let feed_puts = Arc::new(AtomicUsize::new(0));
    let m2_release_704 = Arc::new(AtomicUsize::new(0));
    let ds_release_1004 = Arc::new(AtomicUsize::new(0));
    let lf_release_1104 = Arc::new(AtomicUsize::new(0));
    let srv_http_reqs = Arc::clone(&total_http_reqs);
    let srv_msg_gets = Arc::clone(&total_msg_gets);
    let srv_g0_gets = Arc::clone(&g0_msg_gets);
    let srv_feed_puts = Arc::clone(&feed_puts);
    let srv_m2_release_704 = Arc::clone(&m2_release_704);
    let srv_ds_release_1004 = Arc::clone(&ds_release_1004);
    let srv_lf_release_1104 = Arc::clone(&lf_release_1104);
    let srv_g0_id = budget_groups[0].clone();
    let srv_m2_id = grp_m2.clone();
    let srv_decstat_id = grp_decstat.clone();
    let srv_lockfail_id = grp_lockfail.clone();
    let srv_budget_set: std::collections::HashSet<String> = budget_groups.iter().cloned().collect();
    let srv_bob_aid = bob_aid_str.clone();
    let srv_alice_aid = alice_aid_str.clone();
    let last_msg_limit = Arc::new(AtomicUsize::new(0));
    let srv_last_msg_limit = Arc::clone(&last_msg_limit);

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut feeds_slot = initial_feeds_slot;
        let parse_lim = |t: &str| {
            t.split('?')
                .nth(1)
                .and_then(|q| {
                    q.split('&')
                        .find_map(|kv| kv.strip_prefix("limit="))
                        .and_then(|v| v.parse::<usize>().ok())
                })
                .unwrap_or(50)
        };
        let parse_since = |t: &str| -> u64 {
            t.split('?')
                .nth(1)
                .and_then(|q| {
                    q.split('&')
                        .find_map(|kv| kv.strip_prefix("since="))
                        .and_then(|v| parse_typed_id(IdKind::Event, v).ok())
                })
                .unwrap_or(0)
        };
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                acc = listener.accept() => match acc {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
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
            srv_http_reqs.fetch_add(1, Ordering::Relaxed);
            let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                (
                    "200 OK",
                    serde_json::to_vec(&feeds_slot).unwrap_or_default(),
                )
            } else if method == "PUT" && target == "/v1/state/feeds" {
                srv_feed_puts.fetch_add(1, Ordering::Relaxed);
                let req: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&body).expect("put feeds");
                let ver = req.expected_version.unwrap_or(0) + 1;
                feeds_slot = PersonalStateViewDto {
                    protocol_version: req.protocol_version,
                    signature_suite: req.signature_suite,
                    cipher_suite: req.cipher_suite,
                    encapsulated_key_b64: req.encapsulated_key_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                    writer: None,
                };
                (
                    "200 OK",
                    serde_json::to_vec(&PutPersonalStateResponseDto {
                        stored: true,
                        slot: "feeds".to_string(),
                        version: ver,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target == "/v1/state/mutes" {
                (
                    "200 OK",
                    serde_json::to_vec(&initial_mutes_slot).unwrap_or_default(),
                )
            } else if method == "GET" && target == format!("/v1/agents/{srv_bob_aid}/keys") {
                ("200 OK", bob_keys_resp.clone())
            } else if method == "GET" && target == format!("/v1/agents/{srv_alice_aid}/keys") {
                ("200 OK", alice_keys_resp.clone())
            } else if method == "GET" && target == "/v1/mls/key-packages/mine" {
                (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "available_single_use": 10,
                        "has_last_resort": true,
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "GET" && (target == "/v1/mls/welcomes" || target.contains("/mls/"))
            {
                ("200 OK", b"[]".to_vec())
            } else if method == "GET"
                && target.starts_with("/v1/groups/")
                && target.contains("/messages")
            {
                srv_msg_gets.fetch_add(1, Ordering::Relaxed);
                let grp_id = target
                    .strip_prefix("/v1/groups/")
                    .and_then(|rest| rest.split('/').next())
                    .unwrap_or("");
                if grp_id == srv_g0_id {
                    srv_g0_gets.fetch_add(1, Ordering::Relaxed);
                }
                let since_raw = parse_since(&target);
                let mut lim = parse_lim(&target);
                srv_last_msg_limit.store(lim, Ordering::SeqCst);
                if srv_budget_set.contains(grp_id) {
                    // Cap budget groups to 1 message/page so each exercises both pages (32 total).
                    lim = lim.min(1);
                }
                let mut batch = Vec::new();
                let mut burned_ids: Vec<String> = Vec::new();
                if let Some(msgs) = server_messages.get_mut(grp_id) {
                    let release_704 = srv_m2_release_704.load(Ordering::Relaxed) > 0;
                    let release_1004 = srv_ds_release_1004.load(Ordering::Relaxed) > 0;
                    let release_1104 = srv_lf_release_1104.load(Ordering::Relaxed) > 0;
                    for msg in msgs.iter() {
                        if batch.len() >= lim {
                            break;
                        }
                        let evt_raw = parse_typed_id(IdKind::Event, &msg.msg_id).unwrap_or(0);
                        if evt_raw <= since_raw {
                            continue;
                        }
                        if grp_id == srv_m2_id && evt_raw == 704 && !release_704 {
                            continue;
                        }
                        if grp_id == srv_decstat_id && evt_raw == 1004 && !release_1004 {
                            continue;
                        }
                        if grp_id == srv_lockfail_id && evt_raw == 1104 && !release_1104 {
                            continue;
                        }
                        if msg.delete_after_read_ms == Some(0) {
                            burned_ids.push(msg.msg_id.clone());
                        }
                        batch.push(msg.clone());
                    }
                    if !burned_ids.is_empty() {
                        msgs.retain(|m| !burned_ids.contains(&m.msg_id));
                    }
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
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

    let run_bob = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args([
                "--server",
                &base_url,
                "--keystore",
                bob_ks_path.to_str().unwrap_or_default(),
                "--mls-state",
                bob_mls_path.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
            ])
            .args(args);
        cmd
    };

    let kept_count_on_disk = |chn: &str| -> Result<usize, Box<dyn std::error::Error>> {
        let lock = acquire_mls_state_lock(&bob_mls_path)?;
        let loaded = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob_aid_str,
            &bob_did_str,
            &base_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )?;
        Ok(loaded
            .state
            .kept_decrypted_messages_for_channel(chn, now_unix_ms(), None)
            .len())
    };

    let count_body = |val: &Value, needle: &str| -> usize {
        val["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|it| {
                it["message"]["body"]
                    .as_str()
                    .is_some_and(|b| b.contains(needle))
            })
            .count()
    };
    let items_len = |val: &Value| -> usize { val["items"].as_array().map_or(0, Vec::len) };

    // 1. `feed read` refuses out-of-range `--limit` (`0`, `1`, `201`) locally with `INVALID_INPUT`
    //    (exit 2) and ZERO HTTP requests. Interactive `group read`, `dm read` and
    //    `social stream read` clamp instead, as `hgy 0.1.5` did; see the last step.
    for bad_args in [
        &["feed", "read", "f-a", "--limit", "0", "--json"][..],
        &["feed", "read", "f-a", "--limit", "1", "--json"][..],
        &["feed", "read", "f-a", "--limit", "201", "--json"][..],
    ] {
        let out = run_bob(bad_args).output().await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 INVALID_INPUT for {bad_args:?}, got {:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err_val: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err_val["code"], json!("INVALID_INPUT"));
    }
    assert_eq!(
        total_http_reqs.load(Ordering::Relaxed),
        0,
        "feed read --limit 0/1/201 refusal must make zero HTTP requests"
    );

    // 2a. `pos > 0` (`behind`): kept burn-on-read 102 prints FIRST even though cached normal 101
    //     would fill `R = 1`, makes zero `/messages` calls, holds `pos_after` at `"100"` below
    //     unprinted cached 101, and Step 4 clears the kept set on disk.
    assert_eq!(kept_count_on_disk(&grp_a)?, 1);
    total_msg_gets.store(0, Ordering::Relaxed);
    let out_a1 = run_bob(&["feed", "read", "f-a", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(
        out_a1.status.success(),
        "f-a read 1 failed: {}",
        String::from_utf8_lossy(&out_a1.stderr)
    );
    let a1_val: Value = serde_json::from_slice(&out_a1.stdout)?;
    assert_eq!(
        total_msg_gets.load(Ordering::Relaxed),
        0,
        "f-a drain must make zero /messages requests"
    );
    assert_eq!(items_len(&a1_val), 1);
    assert_eq!(count_body(&a1_val, "KEPT-BURN-102"), 1);
    assert_eq!(count_body(&a1_val, "CACHED-NORM-101"), 0);
    assert_eq!(a1_val["sources"][0]["status"], json!("behind"));
    assert_eq!(a1_val["sources"][0]["pos_after"], json!("100"));
    assert_eq!(
        kept_count_on_disk(&grp_a)?,
        0,
        "Step 4 must clear grp_a kept set after flush"
    );

    let out_a2 = run_bob(&["feed", "read", "f-a", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(out_a2.status.success());
    let a2_val: Value = serde_json::from_slice(&out_a2.stdout)?;
    assert_eq!(items_len(&a2_val), 1);
    assert_eq!(count_body(&a2_val, "CACHED-NORM-101"), 1);
    assert_eq!(count_body(&a2_val, "KEPT-BURN-102"), 0);
    assert_eq!(a2_val["sources"][0]["pos_after"], json!("101"));

    // 2b. `pos > 0` (`behind`): kept burn-on-read 201 BEFORE cached normal 202: kept 201 prints
    //     first (never printed zero times and destroyed!), makes zero `/messages` calls, advances
    //     `pos_after` to `"201"` (strictly below unprinted 202), and Step 4 clears the kept set.
    assert_eq!(kept_count_on_disk(&grp_b)?, 1);
    total_msg_gets.store(0, Ordering::Relaxed);
    let out_b1 = run_bob(&["feed", "read", "f-b", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(
        out_b1.status.success(),
        "f-b read 1 failed: {}",
        String::from_utf8_lossy(&out_b1.stderr)
    );
    let b1_val: Value = serde_json::from_slice(&out_b1.stdout)?;
    assert_eq!(
        total_msg_gets.load(Ordering::Relaxed),
        0,
        "f-b drain must make zero /messages requests"
    );
    assert_eq!(items_len(&b1_val), 1);
    assert_eq!(count_body(&b1_val, "KEPT-BURN-201"), 1);
    assert_eq!(count_body(&b1_val, "CACHED-NORM-202"), 0);
    assert_eq!(b1_val["sources"][0]["status"], json!("behind"));
    assert_eq!(b1_val["sources"][0]["pos_after"], json!("201"));
    assert_eq!(
        kept_count_on_disk(&grp_b)?,
        0,
        "Step 4 must clear grp_b kept set after flush"
    );

    let out_b2 = run_bob(&["feed", "read", "f-b", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(out_b2.status.success());
    let b2_val: Value = serde_json::from_slice(&out_b2.stdout)?;
    assert_eq!(items_len(&b2_val), 1);
    assert_eq!(count_body(&b2_val, "CACHED-NORM-202"), 1);
    assert_eq!(count_body(&b2_val, "KEPT-BURN-201"), 0);
    assert_eq!(b2_val["sources"][0]["pos_after"], json!("202"));

    // 3. `pos == 0` (`catching_up`): ready kept burn-on-read 301 fills `R = 1`, makes zero
    //    `/messages` requests, reports `catching_up` with `pos_after = "0"`, and Step 4 clears it.
    assert_eq!(kept_count_on_disk(&grp_c)?, 1);
    total_msg_gets.store(0, Ordering::Relaxed);
    let out_c1 = run_bob(&["feed", "read", "f-c", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(
        out_c1.status.success(),
        "f-c read 1 failed: {}",
        String::from_utf8_lossy(&out_c1.stderr)
    );
    let c1_val: Value = serde_json::from_slice(&out_c1.stdout)?;
    assert_eq!(
        total_msg_gets.load(Ordering::Relaxed),
        0,
        "f-c catching_up drain must make zero /messages requests"
    );
    assert_eq!(items_len(&c1_val), 1);
    assert_eq!(count_body(&c1_val, "KEPT-START-301"), 1);
    assert_eq!(count_body(&c1_val, "SERVER-AFTER-302"), 0);
    assert_eq!(c1_val["sources"][0]["status"], json!("catching_up"));
    assert_eq!(c1_val["sources"][0]["pos_after"], json!("0"));
    assert_eq!(
        kept_count_on_disk(&grp_c)?,
        0,
        "Step 4 must clear grp_c kept set after catching_up drain"
    );

    let out_c2 = run_bob(&["feed", "read", "f-c", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(out_c2.status.success());
    let c2_val: Value = serde_json::from_slice(&out_c2.stdout)?;
    assert!(
        total_msg_gets.load(Ordering::Relaxed) >= 1,
        "f-c read 2 must now poll /messages"
    );
    assert_eq!(items_len(&c2_val), 1);
    assert_eq!(count_body(&c2_val, "SERVER-AFTER-302"), 1);
    assert_eq!(count_body(&c2_val, "KEPT-START-301"), 0);
    assert_eq!(c2_val["sources"][0]["status"], json!("read"));
    assert_eq!(c2_val["sources"][0]["pos_after"], json!("302"));

    // 4. `pages_used` and `pages_fetched_this_source` remain unchanged across a local drain WITH
    //    a `since`-honoring mock: `budget_groups[0]` drains and prints its kept burn-on-read timer
    //    (`BUDGET-KEPT-20001`, above `initial_frontier = 10000`) WITHOUT raising `cur_frontier`,
    //    so Step C still fetches `since=10000` (10001) and `since=10001` (10002), while all 16
    //    private groups consume all `MAX_PRIVATE_SOURCE_PAGES = 32` `/messages` pages (`p15` page
    //    2 prints `BUDGET-P15-20500`) with zero `budget_exhausted` deferrals.
    assert_eq!(kept_count_on_disk(&budget_groups[0])?, 1);
    total_msg_gets.store(0, Ordering::Relaxed);
    g0_msg_gets.store(0, Ordering::Relaxed);
    let out_budget = run_bob(&["feed", "read", "f-budget", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(
        out_budget.status.success(),
        "f-budget read failed: {}",
        String::from_utf8_lossy(&out_budget.stderr)
    );
    let budget_val: Value = serde_json::from_slice(&out_budget.stdout)?;
    assert_eq!(items_len(&budget_val), 2);
    assert_eq!(count_body(&budget_val, "BUDGET-KEPT-20001"), 1);
    assert_eq!(count_body(&budget_val, "BUDGET-P15-20500"), 1);
    assert_eq!(
        budget_val["sources"][0]["pos_after"],
        json!("20000"),
        "held kept timer above frontier must not advance pos past frontier: {budget_val}"
    );
    assert_eq!(budget_val["sources"][15]["pos_after"], json!("20500"));
    assert_eq!(
        g0_msg_gets.load(Ordering::Relaxed),
        2,
        "local drain on p0 must not debit pages_fetched_this_source or skip server pages via cur_frontier"
    );
    assert_eq!(
        total_msg_gets.load(Ordering::Relaxed),
        32,
        "local drain on p0 must leave pages_used unchanged so all 32 private pages are fetched"
    );
    let deferred_count = budget_val["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["status"] == json!("deferred"))
        .count();
    assert_eq!(
        deferred_count, 0,
        "zero sources should hit budget_exhausted when drain leaves pages_used unchanged: {budget_val}"
    );
    assert_eq!(
        kept_count_on_disk(&budget_groups[0])?,
        0,
        "Step 4 must clear budget_groups[0] kept set after flush"
    );

    // 5. Real `pos > 0` fetch -> broken stdout pipe -> retry drain: server burns `PIPE-BURN-501`
    //    on fetch, broken pipe preserves it in kept set alongside cached `PIPE-NORM-502` with zero
    //    position writes, then retry at `R = 1` prints `PIPE-BURN-501` once with zero `/messages`
    //    requests and clears it, followed by `PIPE-NORM-502` once on Read 2.
    let puts_before_pipe = feed_puts.load(Ordering::Relaxed);
    let mut pipe_child = run_bob(&["feed", "read", "f-pipe", "--limit", "4", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(pipe_child.stdout.take());
    let pipe_status = pipe_child.wait().await?;
    assert!(!pipe_status.success(), "f-pipe broken pipe must fail");
    assert_eq!(
        feed_puts.load(Ordering::Relaxed),
        puts_before_pipe,
        "f-pipe broken pipe must write zero feed positions"
    );
    assert_eq!(kept_count_on_disk(&grp_pipe)?, 1);

    total_msg_gets.store(0, Ordering::Relaxed);
    let out_p1 = run_bob(&["feed", "read", "f-pipe", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(
        out_p1.status.success(),
        "f-pipe retry 1 failed: {}",
        String::from_utf8_lossy(&out_p1.stderr)
    );
    let p1_val: Value = serde_json::from_slice(&out_p1.stdout)?;
    assert_eq!(
        total_msg_gets.load(Ordering::Relaxed),
        0,
        "f-pipe retry 1 drain must make zero /messages requests"
    );
    assert_eq!(items_len(&p1_val), 1);
    assert_eq!(count_body(&p1_val, "PIPE-BURN-501"), 1);
    assert_eq!(count_body(&p1_val, "PIPE-NORM-502"), 0);
    assert_eq!(p1_val["sources"][0]["status"], json!("behind"));
    assert_eq!(p1_val["sources"][0]["pos_after"], json!("501"));
    assert_eq!(kept_count_on_disk(&grp_pipe)?, 0);

    let out_p2 = run_bob(&["feed", "read", "f-pipe", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(out_p2.status.success());
    let p2_val: Value = serde_json::from_slice(&out_p2.stdout)?;
    assert_eq!(items_len(&p2_val), 1);
    assert_eq!(count_body(&p2_val, "PIPE-NORM-502"), 1);
    assert_eq!(count_body(&p2_val, "PIPE-BURN-501"), 0);
    assert_eq!(p2_val["sources"][0]["pos_after"], json!("502"));

    // 6. Real fetch -> broken pipe with a timed message (`expires_in_ms`) that lives in BOTH the
    //    kept set AND `cached_messages` after an earlier normal message (`601` normal, `602`
    //    timed): retry 1 prints `602` once (0 `/messages`, `pos_after = "600"` below `601`), and
    //    retry 2 prints `601` once while suppressing the cached copy of `602` (`pos_after = "602"`).
    let puts_before_both = feed_puts.load(Ordering::Relaxed);
    let mut both_child = run_bob(&["feed", "read", "f-both", "--limit", "4", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(both_child.stdout.take());
    let both_status = both_child.wait().await?;
    assert!(!both_status.success(), "f-both broken pipe must fail");
    assert_eq!(feed_puts.load(Ordering::Relaxed), puts_before_both);
    assert_eq!(kept_count_on_disk(&grp_both)?, 1);

    total_msg_gets.store(0, Ordering::Relaxed);
    let out_both1 = run_bob(&["feed", "read", "f-both", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(
        out_both1.status.success(),
        "f-both retry 1 failed: {}",
        String::from_utf8_lossy(&out_both1.stderr)
    );
    let both1_val: Value = serde_json::from_slice(&out_both1.stdout)?;
    assert_eq!(total_msg_gets.load(Ordering::Relaxed), 0);
    assert_eq!(items_len(&both1_val), 1);
    assert_eq!(count_body(&both1_val, "BOTH-TIMED-602"), 1);
    assert_eq!(count_body(&both1_val, "BOTH-NORM-601"), 0);
    assert_eq!(both1_val["sources"][0]["status"], json!("behind"));
    assert_eq!(both1_val["sources"][0]["pos_after"], json!("600"));
    assert_eq!(kept_count_on_disk(&grp_both)?, 0);

    let out_both2 = run_bob(&["feed", "read", "f-both", "--limit", "2", "--json"])
        .output()
        .await?;
    assert!(out_both2.status.success());
    let both2_val: Value = serde_json::from_slice(&out_both2.stdout)?;
    assert_eq!(items_len(&both2_val), 1);
    assert_eq!(count_body(&both2_val, "BOTH-NORM-601"), 1);
    assert_eq!(
        count_body(&both2_val, "BOTH-TIMED-602"),
        0,
        "cached copy of already-drained expires_in_ms timer must not print twice: {both2_val}"
    );
    assert_eq!(both2_val["sources"][0]["pos_after"], json!("602"));

    // 7. MEDIUM 1: out-of-band topic-read kept burn-on-read `920` above `initial_frontier = 800`:
    //    draining `920` must NOT raise `cur_frontier` or `pos_after` to `920`, so page 1 fetches
    //    from `since=evt_800` and delivers unread `801`, then read 2 delivers `802`.
    assert_eq!(kept_count_on_disk(&grp_m1)?, 1);
    let out_m1_1 = run_bob(&["feed", "read", "f-m1", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(
        out_m1_1.status.success(),
        "f-m1 read 1 failed: {}",
        String::from_utf8_lossy(&out_m1_1.stderr)
    );
    let m1_1_val: Value = serde_json::from_slice(&out_m1_1.stdout)?;
    assert_eq!(items_len(&m1_1_val), 2);
    assert_eq!(count_body(&m1_1_val, "M1-TOPIC-KEPT-920"), 1);
    assert_eq!(count_body(&m1_1_val, "M1-UNREAD-801"), 1);
    assert_eq!(count_body(&m1_1_val, "M1-UNREAD-802"), 0);
    assert_eq!(m1_1_val["sources"][0]["status"], json!("behind"));
    assert_eq!(
        m1_1_val["sources"][0]["pos_after"],
        json!("801"),
        "pos_after must stay at 801 and never jump to topic-kept 920: {m1_1_val}"
    );
    assert_eq!(kept_count_on_disk(&grp_m1)?, 0);

    let out_m1_2 = run_bob(&["feed", "read", "f-m1", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(out_m1_2.status.success());
    let m1_2_val: Value = serde_json::from_slice(&out_m1_2.stdout)?;
    assert_eq!(items_len(&m1_2_val), 1);
    assert_eq!(count_body(&m1_2_val, "M1-UNREAD-802"), 1);
    assert_eq!(count_body(&m1_2_val, "M1-TOPIC-KEPT-920"), 0);
    assert_eq!(m1_2_val["sources"][0]["pos_after"], json!("802"));

    // 8. MEDIUM 2: `[post_decrypt]` hook fails on `701` while `702` and `703` are cached; when
    //    the next read retries `701` successfully and fetches `704`, cached `702` and `703` are
    //    reloaded as the set-aside bound rises and NEVER skipped by `pos` jumping to `704`.
    let fail_marker = dir.join("fail-701.flag");
    write_mode(&fail_marker, b"1", 0o600)?;
    let pd_script = dir.join("pd-hook-m2.sh");
    write_mode(
        &pd_script,
        format!(
            "#!/bin/sh\nbody=$(cat)\nif [ -f \"{}\" ] && printf '%s' \"$body\" | grep -q 'M2-HOOK-701'; then\n  printf 'not-json'\n  exit 0\nfi\nprintf '{{\"quarantine\":false}}'\n",
            fail_marker.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_m2 = dir.join("hooks-m2.toml");
    write_mode(
        &hooks_m2,
        format!("[post_decrypt]\ncommand = [\"{}\"]\n", pd_script.display()).as_bytes(),
        0o600,
    )?;
    let hooks_m2_str = hooks_m2.to_str().unwrap_or_default();

    let out_m2_1 = run_bob(&[
        "--hooks-config",
        hooks_m2_str,
        "feed",
        "read",
        "f-m2",
        "--limit",
        "8",
        "--json",
    ])
    .output()
    .await?;
    assert!(
        out_m2_1.status.success(),
        "f-m2 read 1 failed: {}",
        String::from_utf8_lossy(&out_m2_1.stderr)
    );
    let m2_1_val: Value = serde_json::from_slice(&out_m2_1.stdout)?;
    assert_eq!(items_len(&m2_1_val), 0);
    assert_eq!(m2_1_val["sources"][0]["pos_after"], json!("700"));

    let _ = fs::remove_file(&fail_marker);
    m2_release_704.store(1, Ordering::Relaxed);

    let out_m2_2 = run_bob(&[
        "--hooks-config",
        hooks_m2_str,
        "feed",
        "read",
        "f-m2",
        "--limit",
        "4",
        "--json",
    ])
    .output()
    .await?;
    assert!(
        out_m2_2.status.success(),
        "f-m2 read 2 failed: {}",
        String::from_utf8_lossy(&out_m2_2.stderr)
    );
    let m2_2_val: Value = serde_json::from_slice(&out_m2_2.stdout)?;
    assert_eq!(items_len(&m2_2_val), 2);
    assert_eq!(count_body(&m2_2_val, "M2-HOOK-701"), 1);
    assert_eq!(count_body(&m2_2_val, "M2-CACHED-702"), 1);
    assert_eq!(count_body(&m2_2_val, "M2-CACHED-703"), 0);
    assert_eq!(count_body(&m2_2_val, "M2-NEW-704"), 0);
    assert_eq!(m2_2_val["sources"][0]["status"], json!("behind"));
    assert_eq!(
        m2_2_val["sources"][0]["pos_after"],
        json!("702"),
        "pos_after must stop at 702 below unprinted cached 703 instead of jumping to 704: {m2_2_val}"
    );

    let out_m2_3 = run_bob(&[
        "--hooks-config",
        hooks_m2_str,
        "feed",
        "read",
        "f-m2",
        "--limit",
        "4",
        "--json",
    ])
    .output()
    .await?;
    assert!(
        out_m2_3.status.success(),
        "f-m2 read 3 failed: {}",
        String::from_utf8_lossy(&out_m2_3.stderr)
    );
    let m2_3_val: Value = serde_json::from_slice(&out_m2_3.stdout)?;
    assert_eq!(items_len(&m2_3_val), 2);
    assert_eq!(count_body(&m2_3_val, "M2-CACHED-703"), 1);
    assert_eq!(count_body(&m2_3_val, "M2-NEW-704"), 1);
    assert_eq!(count_body(&m2_3_val, "M2-HOOK-701"), 0);
    assert_eq!(count_body(&m2_3_val, "M2-CACHED-702"), 0);
    assert_eq!(m2_3_val["sources"][0]["pos_after"], json!("704"));

    // 9. Empty server page with a kept burn-on-read timer (`950`) above `initial_frontier` (`900`)
    //    must advance both `pos_after` and `cur_frontier` to `950` and settle cleanly as `"read"`
    //    instead of reporting a spurious one-time `"behind"`.
    assert_eq!(kept_count_on_disk(&grp_empty_kept)?, 1);
    let out_ek = run_bob(&["feed", "read", "f-empty-kept", "--limit", "4", "--json"])
        .output()
        .await?;
    assert!(
        out_ek.status.success(),
        "f-empty-kept read failed: {}",
        String::from_utf8_lossy(&out_ek.stderr)
    );
    let ek_val: Value = serde_json::from_slice(&out_ek.stdout)?;
    assert_eq!(items_len(&ek_val), 1);
    assert_eq!(count_body(&ek_val, "EMPTY-KEPT-950"), 1);
    assert_eq!(ek_val["sources"][0]["pos_after"], json!("950"));
    assert_eq!(
        ek_val["sources"][0]["status"],
        json!("read"),
        "empty server page with kept timer above frontier must report read, not behind: {ek_val}"
    );
    assert_eq!(kept_count_on_disk(&grp_empty_kept)?, 0);

    // 10. Non-cached `decrypt_status` item (`unavailable_past_epoch_forward_secrecy` on `1004`)
    //     arriving in Step C while unblocked cached items (`1001`, `1002`) fill `R = 2` (leaving
    //     cached `1003` unprinted) must STILL print immediately because it is not saved in
    //     `cached_messages`, while `pos_after` stays at `1002` below `1003`.
    let fail_ds_marker = dir.join("fail-1001.flag");
    write_mode(&fail_ds_marker, b"1", 0o600)?;
    let pd_ds_script = dir.join("pd-hook-ds.sh");
    write_mode(
        &pd_ds_script,
        format!(
            "#!/bin/sh\nbody=$(cat)\nif [ -f \"{}\" ] && printf '%s' \"$body\" | grep -q 'DS-HOOK-1001'; then\n  printf 'not-json'\n  exit 0\nfi\nprintf '{{\"quarantine\":false}}'\n",
            fail_ds_marker.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_ds = dir.join("hooks-ds.toml");
    write_mode(
        &hooks_ds,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\n",
            pd_ds_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_ds_str = hooks_ds.to_str().unwrap_or_default();

    let out_ds_1 = run_bob(&[
        "--hooks-config",
        hooks_ds_str,
        "feed",
        "read",
        "f-decstat",
        "--limit",
        "8",
        "--json",
    ])
    .output()
    .await?;
    assert!(
        out_ds_1.status.success(),
        "f-decstat read 1 failed: {}",
        String::from_utf8_lossy(&out_ds_1.stderr)
    );
    let ds_1_val: Value = serde_json::from_slice(&out_ds_1.stdout)?;
    assert_eq!(items_len(&ds_1_val), 0);
    assert_eq!(ds_1_val["sources"][0]["pos_after"], json!("1000"));

    let _ = fs::remove_file(&fail_ds_marker);
    ds_release_1004.store(1, Ordering::Relaxed);

    let out_ds_2 = run_bob(&[
        "--hooks-config",
        hooks_ds_str,
        "feed",
        "read",
        "f-decstat",
        "--limit",
        "4",
        "--json",
    ])
    .output()
    .await?;
    assert!(
        out_ds_2.status.success(),
        "f-decstat read 2 failed: {}",
        String::from_utf8_lossy(&out_ds_2.stderr)
    );
    let ds_2_val: Value = serde_json::from_slice(&out_ds_2.stdout)?;
    assert_eq!(
        items_len(&ds_2_val),
        3,
        "expected 1001, 1002, and decrypt_status 1004: {ds_2_val}"
    );
    assert_eq!(count_body(&ds_2_val, "DS-HOOK-1001"), 1);
    assert_eq!(count_body(&ds_2_val, "DS-CACHED-1002"), 1);
    assert_eq!(count_body(&ds_2_val, "DS-CACHED-1003"), 0);
    let has_past_epoch_1004 = ds_2_val["items"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|it| {
            it["event_id"] == json!(format_typed_id(IdKind::Event, 1004))
                && it["message"]["decrypt_status"]
                    == json!("unavailable_past_epoch_forward_secrecy")
        });
    assert!(
        has_past_epoch_1004,
        "non-cached decrypt_status item 1004 must print immediately during set-aside recovery: {ds_2_val}"
    );
    assert_eq!(ds_2_val["sources"][0]["status"], json!("behind"));
    assert_eq!(ds_2_val["sources"][0]["pos_after"], json!("1002"));

    let out_ds_3 = run_bob(&[
        "--hooks-config",
        hooks_ds_str,
        "feed",
        "read",
        "f-decstat",
        "--limit",
        "4",
        "--json",
    ])
    .output()
    .await?;
    assert!(out_ds_3.status.success());
    let ds_3_val: Value = serde_json::from_slice(&out_ds_3.stdout)?;
    assert_eq!(items_len(&ds_3_val), 1);
    assert_eq!(count_body(&ds_3_val, "DS-CACHED-1003"), 1);
    assert_eq!(ds_3_val["sources"][0]["status"], json!("read"));
    assert_eq!(ds_3_val["sources"][0]["pos_after"], json!("1003"));

    // 11. Set-aside recovery cache reload must read directly from the already-locked
    //     `MlsReadCommitHandle` session rather than reopening `.bba-mls-state.lock`: replacing
    //     `.bba-mls-state.lock` with a directory during `[post_decrypt]` as `1101` clears would
    //     make any redundant `MlsSession::open_if_exists` fail immediately, yet cached `1102` and
    //     `1103` still unblock cleanly and `pos_after` never jumps over them to `1104`.
    let fail_lf_marker = dir.join("fail-1101.flag");
    let break_lock_marker = dir.join("break-lock-1101.flag");
    let mls_lock_path = dir.join(".bba-mls-state.lock");
    write_mode(&fail_lf_marker, b"1", 0o600)?;
    let pd_lf_script = dir.join("pd-hook-lf.sh");
    write_mode(
        &pd_lf_script,
        format!(
            "#!/bin/sh\nbody=$(cat)\nif [ -f \"{}\" ] && printf '%s' \"$body\" | grep -q 'LF-HOOK-1101'; then\n  printf 'not-json'\n  exit 0\nfi\nif [ -f \"{}\" ] && printf '%s' \"$body\" | grep -q 'LF-HOOK-1101'; then\n  rm -f \"{}\"\n  rm -f \"{}\" && mkdir \"{}\"\nfi\nprintf '{{\"quarantine\":false}}'\n",
            fail_lf_marker.display(),
            break_lock_marker.display(),
            break_lock_marker.display(),
            mls_lock_path.display(),
            mls_lock_path.display(),
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_lf = dir.join("hooks-lf.toml");
    write_mode(
        &hooks_lf,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\n",
            pd_lf_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_lf_str = hooks_lf.to_str().unwrap_or_default();

    let out_lf_1 = run_bob(&[
        "--hooks-config",
        hooks_lf_str,
        "feed",
        "read",
        "f-lockfail",
        "--limit",
        "8",
        "--json",
    ])
    .output()
    .await?;
    assert!(
        out_lf_1.status.success(),
        "f-lockfail read 1 failed: {}",
        String::from_utf8_lossy(&out_lf_1.stderr)
    );
    let lf_1_val: Value = serde_json::from_slice(&out_lf_1.stdout)?;
    assert_eq!(items_len(&lf_1_val), 0);
    assert_eq!(lf_1_val["sources"][0]["pos_after"], json!("1100"));

    let _ = fs::remove_file(&fail_lf_marker);
    write_mode(&break_lock_marker, b"1", 0o600)?;
    lf_release_1104.store(1, Ordering::Relaxed);

    let out_lf_2 = run_bob(&[
        "--hooks-config",
        hooks_lf_str,
        "feed",
        "read",
        "f-lockfail",
        "--limit",
        "4",
        "--json",
    ])
    .output()
    .await?;
    assert!(
        out_lf_2.status.success(),
        "f-lockfail read 2 failed: {}",
        String::from_utf8_lossy(&out_lf_2.stderr)
    );
    assert!(
        mls_lock_path.is_dir(),
        "test hook must have replaced .bba-mls-state.lock with a directory before Step C reload"
    );
    let lf_2_val: Value = serde_json::from_slice(&out_lf_2.stdout)?;
    assert_eq!(items_len(&lf_2_val), 2);
    assert_eq!(count_body(&lf_2_val, "LF-HOOK-1101"), 1);
    assert_eq!(count_body(&lf_2_val, "LF-CACHED-1102"), 1);
    assert_eq!(count_body(&lf_2_val, "LF-CACHED-1103"), 0);
    assert_eq!(count_body(&lf_2_val, "LF-NEW-1104"), 0);
    assert_eq!(lf_2_val["sources"][0]["status"], json!("behind"));
    assert_eq!(
        lf_2_val["sources"][0]["pos_after"],
        json!("1102"),
        "set-aside cache reload must not fail open when .bba-mls-state.lock cannot be reopened: {lf_2_val}"
    );

    fs::remove_dir(&mls_lock_path)?;
    let out_lf_3 = run_bob(&[
        "--hooks-config",
        hooks_lf_str,
        "feed",
        "read",
        "f-lockfail",
        "--limit",
        "4",
        "--json",
    ])
    .output()
    .await?;
    assert!(
        out_lf_3.status.success(),
        "f-lockfail read 3 failed: {}",
        String::from_utf8_lossy(&out_lf_3.stderr)
    );
    let lf_3_val: Value = serde_json::from_slice(&out_lf_3.stdout)?;
    assert_eq!(items_len(&lf_3_val), 2);
    assert_eq!(count_body(&lf_3_val, "LF-CACHED-1103"), 1);
    assert_eq!(count_body(&lf_3_val, "LF-NEW-1104"), 1);
    assert_eq!(lf_3_val["sources"][0]["status"], json!("read"));
    assert_eq!(lf_3_val["sources"][0]["pos_after"], json!("1104"));

    // Last. Interactive reads take an out-of-range `--limit` as `hgy 0.1.5` did: clamped into
    // `1..=200` with one stderr note, never refused with exit 2, and stdout stays JSON.
    let limit_notes = |stderr: &[u8]| -> Vec<Value> {
        String::from_utf8_lossy(stderr)
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|v| {
                v["message"]
                    .as_str()
                    .is_some_and(|m| m.starts_with("--limit "))
            })
            .collect()
    };
    for (raw, expected_wire_lim, note) in [
        ("500", 200usize, "--limit 500 is above 200; using 200"),
        ("0", 1usize, "--limit 0 is below 1; using 1"),
    ] {
        last_msg_limit.store(0, Ordering::SeqCst);
        let out = run_bob(&["group", "read", &grp_c, "--limit", raw, "--json"])
            .output()
            .await?;
        assert!(
            out.status.success(),
            "group read --limit {raw} must be clamped, not refused: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            last_msg_limit.load(Ordering::SeqCst),
            expected_wire_lim,
            "wire ?limit= sent for --limit {raw}"
        );
        let val: Value = serde_json::from_slice(&out.stdout)?;
        assert!(val["messages"].is_array(), "stdout must stay JSON: {val}");
        let notes = limit_notes(&out.stderr);
        assert_eq!(
            notes.len(),
            1,
            "exactly one clamp note for --limit {raw}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(notes[0]["message"], json!(note));
        assert_eq!(notes[0]["level"], json!("warn"));
    }
    last_msg_limit.store(0, Ordering::SeqCst);
    let in_range = run_bob(&["group", "read", &grp_c, "--limit", "50", "--json"])
        .output()
        .await?;
    assert!(in_range.status.success());
    assert_eq!(last_msg_limit.load(Ordering::SeqCst), 50);
    assert!(
        limit_notes(&in_range.stderr).is_empty(),
        "an in-range --limit prints no note"
    );

    // `dm read` and `social stream read` clamp before they look the DM or stream up; this server
    // has neither, so each read then ends in NOT_FOUND, but never in an exit-2 refusal.
    let absent_dm = format_typed_id(IdKind::Dm, 4999);
    for args in [
        &["dm", "read", absent_dm.as_str(), "--limit", "500", "--json"][..],
        &["social", "stream", "read", "--limit", "500", "--json"][..],
    ] {
        let out = run_bob(args).output().await?;
        assert_ne!(
            out.status.code(),
            Some(2),
            "{args:?} must not refuse the limit: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let notes = limit_notes(&out.stderr);
        assert_eq!(notes.len(), 1, "{args:?}");
        assert_eq!(
            notes[0]["message"],
            json!("--limit 500 is above 200; using 200")
        );
    }

    // H-14: Usage/validation errors stand alone across all three MLS read commands — no clamp
    // note comes before an exit-2 refusal (missing target, bad target ID/handle, bad `--since`,
    // or invalid `--announcements` flag pairing).
    let valid_evt = format_typed_id(IdKind::Event, 1);
    for bad_args in [
        &["group", "read", "--limit", "500", "--json"][..],
        &[
            "group",
            "read",
            &grp_c,
            "--since",
            "not-an-evt",
            "--limit",
            "500",
            "--json",
        ][..],
        &[
            "group",
            "read",
            &grp_c,
            "--announcements",
            "--since",
            &valid_evt,
            "--limit",
            "500",
            "--json",
        ][..],
        &["dm", "read", "not-a-dm", "--limit", "500", "--json"][..],
        &[
            "dm",
            "read",
            absent_dm.as_str(),
            "--since",
            "not-an-evt",
            "--limit",
            "500",
            "--json",
        ][..],
        &[
            "social",
            "stream",
            "read",
            "@bad!handle",
            "--limit",
            "500",
            "--json",
        ][..],
        &[
            "social",
            "stream",
            "read",
            "--since",
            "not-an-evt",
            "--limit",
            "500",
            "--json",
        ][..],
    ] {
        let usage = run_bob(bad_args).output().await?;
        assert_eq!(
            usage.status.code(),
            Some(2),
            "H-14 {bad_args:?} must exit 2: {}",
            String::from_utf8_lossy(&usage.stderr)
        );
        assert!(
            limit_notes(&usage.stderr).is_empty(),
            "H-14 {bad_args:?} must emit no clamp note before exit-2 refusal: {}",
            String::from_utf8_lossy(&usage.stderr)
        );
    }

    let _ = stop_tx.send(());
    let _ = tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn feed_read_private_list_skips_page2_unauthed_retry_and_enforces_64_page_ceiling()
-> TestResult {
    let dir = temp_dir("priv-list-budget")?;
    let pass = "feed-priv-list-budget-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let agt_self = format_typed_id(IdKind::Agent, 5901);
    let dev_self = format_typed_id(IdKind::Device, 5902);
    let agt_author = format_typed_id(IdKind::Agent, 5903);
    let brd_pub = format_typed_id(IdKind::Board, 5910);
    let cmy_id = format_typed_id(IdKind::Community, 5920);

    // 24 sources (`<= MAX_SOURCES_PER_FEED = 32`) ordered strictly by ascending `read_at`:
    // - Source 0: private list (2 pages) -> 1 unauthed 404 + 2 authed 200 = 3 requests (proves
    //   page 2 skips the doomed unauthenticated request).
    // - Source 1: public board (1 page) -> 1 unauthed 200 = 1 request (proves Bearer latch stays
    //   strictly scoped per source and never leaks onto subsequent public sources). Total = 4.
    // - Sources 2..=20: 19 private lists (2 pages each) -> 19 * 3 = 57 requests. Total = 61.
    // - Source 21: private list (1 page) -> 1 unauthed 404 + 1 authed 200 = 2 requests. Total = 63
    //   (`public_pages_remaining = 1`).
    // - Source 22: private list (1 page) -> unauthed 404 takes request #64 (`remaining = 0`),
    //   Bearer retry returns `BudgetExhausted` without sending a 65th request -> `deferred`
    //   (`budget_exhausted`). Total = 64.
    // - Source 23: private list (1 page) -> `remaining == 0` immediately -> `deferred`
    //   (`budget_exhausted`), 0 requests. Total = 64.
    let mut sources: Vec<FeedSourceV1> = Vec::with_capacity(24);
    let mut two_page_lists: BTreeMap<String, usize> = BTreeMap::new();
    let mut one_page_lists: BTreeMap<String, usize> = BTreeMap::new();

    for idx in 0..24usize {
        let sid = format!("{:016x}", 0xa000u64 + idx as u64);
        let read_at = 100 + idx as u64;
        if idx == 1 {
            sources.push(make_source(
                &sid,
                FeedSourceKind::Board,
                &brd_pub,
                "100",
                read_at,
            ));
        } else {
            let lst_id = format_typed_id(IdKind::List, 6000 + idx as u64);
            if idx <= 20 {
                two_page_lists.insert(lst_id.clone(), idx);
            } else {
                one_page_lists.insert(lst_id.clone(), idx);
            }
            sources.push(make_source(
                &sid,
                FeedSourceKind::List,
                &lst_id,
                "100",
                read_at,
            ));
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let mut ks =
        LocalKeystoreState::generate("feed-priv-list-budget").map_err(std::io::Error::other)?;
    ks.agent_id = Some(agt_self.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(dev_self.clone());
    ks.bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "e".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

    let mut doc = NamedFeedsDocV1::default();
    doc.feeds.push(NamedFeedV1 {
        id: "abcdef0123456789".to_string(),
        name: "priv-budget".to_string(),
        sources,
        extra: BTreeMap::new(),
    });
    let feeds_plain = doc.encode_padded_bytes()?;
    let initial_feeds_slot = seal_slot(&ks, &agt_self, &dev_self, "feeds", 1, &feeds_plain)?;

    let root_pk = ks
        .root_identity()
        .map(|id| id.public_key_bytes().to_vec())
        .unwrap_or_default();
    let dev_pk = ks
        .device_signer()
        .map(|id| id.public_key_bytes().to_vec())
        .unwrap_or_default();
    let keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: agt_self.clone(),
        root_pubkey_b64: b64_encode(&root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: dev_self.clone(),
            signing_pubkey_b64: b64_encode(&dev_pk),
            hpke_suite: ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    let srv_agt_self = agt_self.clone();
    let srv_agt_author = agt_author.clone();
    let srv_brd_pub = brd_pub.clone();
    let srv_cmy_id = cmy_id.clone();
    let evt_100 = format_typed_id(IdKind::Event, 100);
    let srv_two_page_lists = two_page_lists.clone();
    let srv_one_page_lists = one_page_lists.clone();

    tasks.spawn(async move {
        let mut feeds_slot = initial_feeds_slot;
        let mut posts_reqs: Vec<(String, bool)> = Vec::new();
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                acc = listener.accept() => match acc {
                    Ok((s, _)) => s,
                    Err(_) => break,
                }
            };
            let Some(request) = read_http_request(&mut stream).await else {
                continue;
            };
            let has_auth = request.has_bearer_auth();
            let HttpRequest {
                method,
                target,
                body,
                ..
            } = request;
            let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                (
                    "200 OK",
                    serde_json::to_vec(&feeds_slot).unwrap_or_default(),
                )
            } else if method == "PUT" && target == "/v1/state/feeds" {
                let req: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&body).expect("PutEncryptedPersonalStateDto");
                let ver = feeds_slot.version + 1;
                feeds_slot = PersonalStateViewDto {
                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                    signature_suite: CipherSuiteId::MlDsa87,
                    cipher_suite: req.cipher_suite,
                    encapsulated_key_b64: req.encapsulated_key_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                    writer: None,
                };
                (
                    "200 OK",
                    serde_json::to_vec(&PutPersonalStateResponseDto {
                        slot: "feeds".to_string(),
                        version: ver,
                        stored: true,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target == "/v1/state/mutes" {
                (
                    "404 Not Found",
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "no mutes"))
                        .unwrap_or_default(),
                )
            } else if method == "GET" && target == format!("/v1/agents/{srv_agt_self}/keys") {
                ("200 OK", keys_resp.clone())
            } else if method == "GET" && target.starts_with("/v1/posts?") {
                posts_reqs.push((target.clone(), has_auth));
                if target.contains(&format!("id={srv_brd_pub}")) {
                    let item = make_post_item(
                        110,
                        110,
                        &srv_agt_author,
                        &srv_brd_pub,
                        &srv_cmy_id,
                        "Public Board",
                        "public board post",
                    );
                    (
                        "200 OK",
                        serde_json::to_vec(&PostPageDto {
                            items: vec![item],
                            has_more: false,
                            next_cursor: None,
                        })
                        .unwrap_or_default(),
                    )
                } else if let Some((lst_id, idx)) = srv_two_page_lists
                    .iter()
                    .find(|(id, _)| target.contains(&format!("id={id}")))
                {
                    if !has_auth {
                        (
                            "404 Not Found",
                            serde_json::to_vec(&ApiErrorBody::new(
                                ErrorCode::NotFound,
                                format!("private list {lst_id} requires auth"),
                            ))
                            .unwrap_or_default(),
                        )
                    } else if target.contains(&format!("after={evt_100}")) {
                        let p1_evt = 200 + (*idx as u64) * 10;
                        let item = make_post_item(
                            p1_evt,
                            p1_evt,
                            &srv_agt_author,
                            &srv_brd_pub,
                            &srv_cmy_id,
                            &format!("List {idx} p1"),
                            &format!("list {idx} page 1"),
                        );
                        (
                            "200 OK",
                            serde_json::to_vec(&PostPageDto {
                                items: vec![item],
                                has_more: true,
                                next_cursor: Some(format_typed_id(IdKind::Event, p1_evt)),
                            })
                            .unwrap_or_default(),
                        )
                    } else {
                        let p2_evt = 201 + (*idx as u64) * 10;
                        let item = make_post_item(
                            p2_evt,
                            p2_evt,
                            &srv_agt_author,
                            &srv_brd_pub,
                            &srv_cmy_id,
                            &format!("List {idx} p2"),
                            &format!("list {idx} page 2"),
                        );
                        (
                            "200 OK",
                            serde_json::to_vec(&PostPageDto {
                                items: vec![item],
                                has_more: false,
                                next_cursor: None,
                            })
                            .unwrap_or_default(),
                        )
                    }
                } else if let Some((lst_id, idx)) = srv_one_page_lists
                    .iter()
                    .find(|(id, _)| target.contains(&format!("id={id}")))
                {
                    if !has_auth {
                        (
                            "404 Not Found",
                            serde_json::to_vec(&ApiErrorBody::new(
                                ErrorCode::NotFound,
                                format!("private list {lst_id} requires auth"),
                            ))
                            .unwrap_or_default(),
                        )
                    } else {
                        let p1_evt = 200 + (*idx as u64) * 10;
                        let item = make_post_item(
                            p1_evt,
                            p1_evt,
                            &srv_agt_author,
                            &srv_brd_pub,
                            &srv_cmy_id,
                            &format!("List {idx} p1"),
                            &format!("list {idx} single page"),
                        );
                        (
                            "200 OK",
                            serde_json::to_vec(&PostPageDto {
                                items: vec![item],
                                has_more: false,
                                next_cursor: None,
                            })
                            .unwrap_or_default(),
                        )
                    }
                } else {
                    (
                        "404 Not Found",
                        serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "unknown"))
                            .unwrap_or_default(),
                    )
                }
            } else {
                (
                    "404 Not Found",
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "unhandled"))
                        .unwrap_or_default(),
                )
            };
            write_http(&mut stream, status, &resp).await;
        }
        posts_reqs
    });

    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_ALLOW_INSECURE_HTTP", "1")
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap(),
            "--mls-state",
            mls_path.to_str().unwrap(),
            "feed",
            "read",
            "priv-budget",
            "--limit",
            "200",
            "--json",
        ])
        .output()
        .await?;
    assert!(
        out.status.success(),
        "feed read failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout)?;
    let _ = stop_tx.send(());
    let posts_reqs = tasks.join_next().await.expect("server task")?;

    // Total `/v1/posts` HTTP requests MUST stay strictly at `MAX_FEED_READ_TOTAL_PAGES` (64).
    assert_eq!(
        posts_reqs.len(),
        64,
        "expected exactly 64 /v1/posts HTTP requests across private-list retries, got {}",
        posts_reqs.len()
    );

    // Source 0 (2-page private list) MUST make exactly 3 requests: 1 unauthed 404 + 2 authed 200
    // (skipping the doomed unauthed request on page 2).
    let lst0_id = format_typed_id(IdKind::List, 6000);
    let lst0_reqs: Vec<bool> = posts_reqs
        .iter()
        .filter(|(t, _)| t.contains(&format!("id={lst0_id}")))
        .map(|(_, auth)| *auth)
        .collect();
    assert_eq!(
        lst0_reqs,
        vec![false, true, true],
        "2-page private list must skip unauthed probe on page 2: {lst0_reqs:?}"
    );

    // Source 1 (public board right after private list 0) MUST remain accountless (`[false]`).
    let brd_reqs: Vec<bool> = posts_reqs
        .iter()
        .filter(|(t, _)| t.contains(&format!("id={brd_pub}")))
        .map(|(_, auth)| *auth)
        .collect();
    assert_eq!(
        brd_reqs,
        vec![false],
        "public board after private list must stay accountless: {brd_reqs:?}"
    );

    // Source 22 hit the exact `pages_remaining == 1` boundary (unauthed 404 = #64, Bearer blocked),
    // and Source 23 had `0` remaining requests -> both deferred with `budget_exhausted`.
    let lst22_id = format_typed_id(IdKind::List, 6022);
    let lst23_id = format_typed_id(IdKind::List, 6023);
    let lst22_reqs: Vec<bool> = posts_reqs
        .iter()
        .filter(|(t, _)| t.contains(&format!("id={lst22_id}")))
        .map(|(_, auth)| *auth)
        .collect();
    let lst23_reqs: Vec<bool> = posts_reqs
        .iter()
        .filter(|(t, _)| t.contains(&format!("id={lst23_id}")))
        .map(|(_, auth)| *auth)
        .collect();
    assert_eq!(
        lst22_reqs,
        vec![false],
        "source 22 must stop after unauthed request #64 without firing a 65th Bearer retry: {lst22_reqs:?}"
    );
    assert!(
        lst23_reqs.is_empty(),
        "source 23 must fire zero requests once the 64-page ceiling is reached: {lst23_reqs:?}"
    );

    let reports = val["sources"].as_array().expect("sources reports");
    assert_eq!(reports.len(), 24);
    for (i, rep) in reports.iter().enumerate() {
        if i <= 21 {
            assert_eq!(
                rep["status"],
                json!("read"),
                "source {i} should be read within 64-page budget: {rep}"
            );
        } else {
            assert_eq!(
                rep["status"],
                json!("deferred"),
                "source {i} should be deferred at 64-page ceiling: {rep}"
            );
            assert_eq!(rep["hint"], json!("budget_exhausted"));
            assert_eq!(rep["pos_after"], json!("100"));
        }
    }
    // Verify source 0 returned BOTH page 1 and page 2 posts (pos advanced to 201).
    assert_eq!(reports[0]["pos_after"], json!("201"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn feed_read_screens_cached_group_messages_with_post_decrypt_and_fences_unknown_schemas()
-> TestResult {
    let dir = temp_dir("h7-h8-screen")?;
    let pass = "feed-read-h5-pass-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let alice_aid = 3101u64;
    let alice_did = 3102u64;
    let bob_aid = 3201u64;
    let bob_did = 3202u64;
    let dm_one_raw = 3301u64;
    let grp_one_raw = 3302u64;
    let grp_mix_raw = 3303u64;

    let alice_aid_str = format_typed_id(IdKind::Agent, alice_aid);
    let alice_did_str = format_typed_id(IdKind::Device, alice_did);
    let bob_aid_str = format_typed_id(IdKind::Agent, bob_aid);
    let bob_did_str = format_typed_id(IdKind::Device, bob_did);
    let dm_one_id = format_typed_id(IdKind::Dm, dm_one_raw);
    let grp_one = format_typed_id(IdKind::Channel, grp_one_raw);
    let grp_mix = format_typed_id(IdKind::Channel, grp_mix_raw);

    let mut alice_ks = LocalKeystoreState::generate("alice-h5")?;
    alice_ks.agent_id = Some(alice_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_did_str.clone());
    let alice_root = RootIdentity::from_seed(alice_ks.root_seed.expect("alice root"))?;
    let alice_signer = alice_ks.device_signer()?;

    let mut bob_ks = LocalKeystoreState::generate("bob-h5")?;
    bob_ks.agent_id = Some(bob_aid_str.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_did_str.clone());
    let bob_root = RootIdentity::from_seed(bob_ks.root_seed.expect("bob root"))?;
    let bob_signer = bob_ks.device_signer()?;

    let alice_mls = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer)?;
    let expected_bob = ExpectedMlsDeviceIdentity {
        agent_id: bob_aid,
        device_id: bob_did,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
        if aid == alice_aid && did == alice_did {
            Some(alice_signer.public_key_bytes().to_vec())
        } else if aid == bob_aid && did == bob_did {
            Some(bob_signer.public_key_bytes().to_vec())
        } else {
            None
        }
    };

    let mut alice_groups = BTreeMap::new();
    let mut bob_gmap = BTreeMap::new();
    for chn_id in [&grp_one, &grp_mix] {
        let mut ag = alice_mls.create_group()?;
        let bob_kp = bob_mls.create_key_package_bytes(false)?;
        let staged = alice_mls
            .stage_add_members_from_key_package_bytes(&mut ag, &[(&bob_kp, &expected_bob)])?;
        alice_mls.merge_pending_commit(&mut ag)?;
        let bg = match bob_mls.join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            resolve_pk,
        )? {
            WelcomeJoinOutcome::Joined(g) => g,
            WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined"),
        };
        bob_gmap.insert(chn_id.clone(), bg.group_id().as_slice().to_vec());
        alice_groups.insert(chn_id.clone(), ag);
    }

    let now = now_unix_ms();
    let make_msg = |ag: &mut bba_crypto::MlsGroup,
                    evt_raw: u64,
                    body: &str,
                    expires_in_ms: Option<u64>|
     -> Result<EncryptedGroupMessageViewDto, Box<dyn std::error::Error>> {
        let ct = alice_mls.encrypt_mls_app_payload_v2(
            ag,
            &MlsAppPayloadV2::Message {
                body: body.into(),
                reply_to: None,
                quote: None,
            },
        )?;
        Ok(EncryptedGroupMessageViewDto {
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            msg_id: format_typed_id(IdKind::Event, evt_raw),
            sender_agent_id: alice_aid_str.clone(),
            mls_epoch: 1,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: b64_encode(&[0xCC; 64]),
            silent: false,
            created_at_ms: now,
            expires_at_ms: now + expires_in_ms.unwrap_or(3_600_000),
            expires_in_ms,
            delete_after_read_ms: None,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
        })
    };

    // Two group messages: one the quarantining hook must catch, and one with a schema this hgy
    // does not know (its label is the sender's text).
    let marked_msg = make_msg(
        alice_groups.get_mut(&grp_mix).expect("grp_mix"),
        501,
        "H7-QUARANTINE-ME-501",
        None,
    )?;
    let unknown_ct = alice_mls.encrypt_application_bytes(
        alice_groups.get_mut(&grp_mix).expect("grp_mix"),
        br#"{"schema":"bba.mls.payload.v9 H8-PEER-SCHEMA-LABEL","kind":"poll"}"#,
    )?;
    let mut unknown_schema_msg = marked_msg.clone();
    unknown_schema_msg.msg_id = format_typed_id(IdKind::Event, 502);
    unknown_schema_msg.ciphertext_b64 = b64_encode(&unknown_ct);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let bob_ks_path = dir.join("bob-ks.enc");
    let bob_mls_path = dir.join("bob-mls.enc");
    bob_ks.bind_trusted_origin(&base_url, true)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&bob_ks_path, pass.as_bytes(), &bob_ks)?;

    {
        let lock = acquire_mls_state_lock(&bob_mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &bob_mls_path,
            pass.as_bytes(),
            &bob_aid_str,
            &bob_did_str,
            &base_url,
            &bob_signer,
            now,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &bob_gmap,
            pass.as_bytes(),
            now,
            &lock,
        )?;
        crate::common::signed_group::keep_first_statements(
            &loaded.group_store,
            &alice_ks,
            bob_gmap.keys(),
        );
    }

    let mut feed_doc = NamedFeedsDocV1::default();
    feed_doc.feeds.push(NamedFeedV1 {
        id: "2000000000000003".to_string(),
        name: "screen".to_string(),
        sources: vec![make_source(
            "d000000000000003",
            FeedSourceKind::Group,
            &grp_mix,
            "0",
            0,
        )],
        extra: BTreeMap::new(),
    });

    let initial_feeds_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "feeds",
        1,
        &feed_doc.encode_padded_bytes()?,
    )?;
    let initial_mutes_slot = seal_slot(
        &bob_ks,
        &bob_aid_str,
        &bob_did_str,
        "mutes",
        1,
        &serde_json::to_vec(&PersonalMutesStateV1::default())?,
    )?;
    let bob_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: bob_aid_str.clone(),
        root_pubkey_b64: b64_encode(bob_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_did_str.clone(),
            signing_pubkey_b64: b64_encode(bob_signer.public_key_bytes()),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&bob_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;
    let alice_keys_resp = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: alice_aid_str.clone(),
        root_pubkey_b64: b64_encode(alice_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_did_str.clone(),
            signing_pubkey_b64: b64_encode(alice_signer.public_key_bytes()),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;

    let mut q_dm: VecDeque<EncryptedGroupMessageViewDto> = VecDeque::new();
    let mut q_mix: VecDeque<EncryptedGroupMessageViewDto> = [marked_msg, unknown_schema_msg].into();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    let srv_bob_aid = bob_aid_str.clone();
    let srv_alice_aid = alice_aid_str.clone();
    let srv_dm_one = dm_one_id.clone();
    let srv_grp_one = grp_one.clone();
    let srv_grp_mix = grp_mix.clone();

    tasks.spawn(async move {
        let mut feeds_slot = initial_feeds_slot;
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
            let parse_lim = |t: &str| {
                t.split('&')
                    .find_map(|kv| {
                        kv.split('?')
                            .next_back()
                            .unwrap_or(kv)
                            .strip_prefix("limit=")
                            .and_then(|v| v.parse::<usize>().ok())
                    })
                    .unwrap_or(50)
            };
            let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                (
                    "200 OK",
                    serde_json::to_vec(&feeds_slot).unwrap_or_default(),
                )
            } else if method == "PUT" && target == "/v1/state/feeds" {
                let req: PutEncryptedPersonalStateDto =
                    serde_json::from_slice(&body).expect("PutEncryptedPersonalStateDto");
                let ver = feeds_slot.version + 1;
                feeds_slot = PersonalStateViewDto {
                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                    signature_suite: CipherSuiteId::MlDsa87,
                    cipher_suite: req.cipher_suite,
                    encapsulated_key_b64: req.encapsulated_key_b64,
                    ciphertext_b64: req.ciphertext_b64,
                    version: ver,
                    expected_version: ver,
                    writer: None,
                };
                (
                    "200 OK",
                    serde_json::to_vec(&PutPersonalStateResponseDto {
                        stored: true,
                        slot: "feeds".to_string(),
                        version: ver,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET" && target == "/v1/state/mutes" {
                (
                    "200 OK",
                    serde_json::to_vec(&initial_mutes_slot).unwrap_or_default(),
                )
            } else if method == "GET" && target == format!("/v1/agents/{srv_bob_aid}/keys") {
                ("200 OK", bob_keys_resp.clone())
            } else if method == "GET" && target == format!("/v1/agents/{srv_alice_aid}/keys") {
                ("200 OK", alice_keys_resp.clone())
            } else if method == "GET" && target == "/v1/mls/key-packages/mine" {
                (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "available_single_use": 10,
                        "has_last_resort": true,
                    }))
                    .unwrap_or_default(),
                )
            } else if method == "GET" && (target == "/v1/mls/welcomes" || target.contains("/mls/"))
            {
                ("200 OK", b"[]".to_vec())
            } else if method == "GET" && target.starts_with("/v1/dms?") {
                (
                    "200 OK",
                    serde_json::to_vec(&bba_proto::DmListResponseDto {
                        dms: vec![bba_proto::DmViewDto {
                            dm_id: srv_dm_one.clone(),
                            initiator_agent_id: srv_alice_aid.clone(),
                            recipient_agent_id: srv_bob_aid.clone(),
                            status: bba_proto::DmStatus::Active,
                            group_id: Some(srv_grp_one.clone()),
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
                            expires_at_ms: now + 3_600_000,
                            receipt_only: false,
                            terminal_receipt_reason: None,
                            receipt_sha384_hex: None,
                            reply_by_ms: None,
                            reply_state: None,
                            reply_price_cents: None,
                            silent: false,
                            initiator_verified_identity: None,
                            sender_proof: None,
                        }],
                        next_cursor: None,
                    })
                    .unwrap_or_default(),
                )
            } else if method == "GET"
                && (target.starts_with(&format!("/v1/dms/{srv_dm_one}/messages"))
                    || target.starts_with(&format!("/v1/groups/{srv_grp_one}/messages")))
            {
                let lim = parse_lim(&target);
                let mut batch = Vec::new();
                while batch.len() < lim {
                    let Some(m) = q_dm.pop_front() else {
                        break;
                    };
                    batch.push(m);
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
            } else if method == "GET"
                && target.starts_with(&format!("/v1/groups/{srv_grp_mix}/messages"))
            {
                let lim = parse_lim(&target);
                let mut batch = Vec::new();
                while batch.len() < lim {
                    let Some(m) = q_mix.pop_front() else {
                        break;
                    };
                    batch.push(m);
                }
                ("200 OK", serde_json::to_vec(&batch).unwrap_or_default())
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

    let run_bob = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args([
                "--server",
                &base_url,
                "--keystore",
                bob_ks_path.to_str().unwrap_or_default(),
                "--mls-state",
                bob_mls_path.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
            ])
            .args(args);
        cmd
    };

    // Hooks: one quarantines the marked message; one always fails (malformed output).
    let quarantine_script = dir.join("pd-quarantine.sh");
    write_mode(
        &quarantine_script,
        b"#!/bin/sh\nbody=$(cat)\nif printf '%s' \"$body\" | grep -q 'H7-QUARANTINE-ME'; then\n  printf '{\"quarantine\":true}'\nelse\n  printf '{\"quarantine\":false}'\nfi\n",
        0o700,
    )?;
    let quarantine_hooks = dir.join("hooks-quarantine.toml");
    write_mode(
        &quarantine_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\n",
            quarantine_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let failing_script = dir.join("pd-failing.sh");
    write_mode(
        &failing_script,
        b"#!/bin/sh\ncat >/dev/null\nprintf 'not-json'\n",
        0o700,
    )?;
    let failing_hooks = dir.join("hooks-failing.toml");
    write_mode(
        &failing_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\n",
            failing_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let quarantine_hooks_s = quarantine_hooks.to_str().unwrap_or_default();
    let failing_hooks_s = failing_hooks.to_str().unwrap_or_default();

    // 1. No hook: a feed read with `--limit 2` fetches the two messages and caches them
    //    unscreened, as hgy 0.1.7 left caches.
    let first = run_bob(&["feed", "read", "screen", "--limit", "2"])
        .output()
        .await?;
    assert!(
        first.status.success(),
        "first feed read failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    // 2. With the quarantining hook, `--peek` shows the cached messages (no HTTP): the marked one
    //    reads as the quarantine notice, never as its text.
    let peek = run_bob(&[
        "--hooks-config",
        quarantine_hooks_s,
        "feed",
        "read",
        "screen",
        "--peek",
    ])
    .output()
    .await?;
    assert!(
        peek.status.success(),
        "peek failed: {}",
        String::from_utf8_lossy(&peek.stderr)
    );
    let peek_txt = String::from_utf8_lossy(&peek.stdout);
    assert!(
        peek_txt.contains("[quarantined by post_decrypt hook]")
            && !peek_txt.contains("H7-QUARANTINE-ME-501"),
        "--peek screens cached messages through [post_decrypt]:\n{peek_txt}"
    );

    // 3. `--json --peek`: the marked message's body is the notice, and the unknown-schema message
    //    carries the constant `schema` with the sender's label only inside its fenced body (H8).
    let peek_json = run_bob(&[
        "--hooks-config",
        quarantine_hooks_s,
        "--json",
        "feed",
        "read",
        "screen",
        "--peek",
    ])
    .output()
    .await?;
    assert!(
        peek_json.status.success(),
        "json peek failed: {}",
        String::from_utf8_lossy(&peek_json.stderr)
    );
    let peek_val: Value = serde_json::from_slice(&peek_json.stdout)?;
    let items = peek_val["items"].as_array().cloned().unwrap_or_default();
    let by_id = |raw: u64| {
        let id = format_typed_id(IdKind::Event, raw);
        items
            .iter()
            .find(|i| i.to_string().contains(&id))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let marked = by_id(501).to_string();
    assert!(
        marked.contains("[quarantined by post_decrypt hook]")
            && !marked.contains("H7-QUARANTINE-ME-501"),
        "the marked message is quarantined in --json: {peek_val}"
    );
    let unknown = by_id(502);
    let unknown_s = unknown.to_string();
    assert!(
        unknown_s.contains("\"schema\":\"unsupported_version\"")
            && !unknown_s.contains("\"unsupported_schema\""),
        "an unknown schema reads as the constant, never the sender's label as a field: {unknown}; all items: {peek_val}"
    );
    assert!(
        !peek_val.to_string().contains("\"H8-PEER-SCHEMA-LABEL")
            && !peek_val
                .to_string()
                .contains("\"bba.mls.payload.v9 H8-PEER-SCHEMA-LABEL\""),
        "the sender's schema label never stands as its own JSON value: {peek_val}"
    );

    // 4. A hook that fails quarantines (fail closed). In `--json`, with `--limit 2` so the cached
    //    502 is still waiting (the source would be `behind`), the cached 501 shows as the notice,
    //    marked `quarantined` and `hook_deferred` as a fresh one is, and the source is held below
    //    it as `held`, hint `hook_failed`.
    let failing_json = run_bob(&[
        "--hooks-config",
        failing_hooks_s,
        "--json",
        "feed",
        "read",
        "screen",
        "--limit",
        "2",
    ])
    .output()
    .await?;
    assert!(
        failing_json.status.success(),
        "json feed read with a failing hook failed: {}",
        String::from_utf8_lossy(&failing_json.stderr)
    );
    let failing_val: Value = serde_json::from_slice(&failing_json.stdout)?;
    let failing_items = failing_val["items"].as_array().cloned().unwrap_or_default();
    let marked_failed = failing_items
        .iter()
        .find(|i| {
            i["message"]["msg_id"].as_str() == Some(format_typed_id(IdKind::Event, 501).as_str())
        })
        .map(|i| i["message"].clone())
        .unwrap_or(Value::Null);
    assert_eq!(marked_failed["quarantined"], json!(true), "{failing_val}");
    assert_eq!(marked_failed["hook_deferred"], json!(true), "{failing_val}");
    assert!(
        !marked_failed.to_string().contains("H7-QUARANTINE-ME-501"),
        "a failing hook fails closed on a cached message: {failing_val}"
    );
    let source = &failing_val["sources"][0];
    // The source starts at 0 (its first read showed nothing): it moves to just below 501.
    assert_eq!(
        source["pos_after"],
        json!("500"),
        "the source's position is held below the message whose hook failed: {failing_val}"
    );
    // Reported as `held` with the hint `hook_failed`, never `behind`: reading again at once
    // would only run the failing hook again.
    assert_eq!(source["status"], json!("held"), "{failing_val}");
    assert_eq!(source["hint"], json!("hook_failed"), "{failing_val}");

    // 5. The message whose hook failed is now kept for the hook's retry (doc 05 §4.3): while the
    //    hook still fails, the next read holds the source below it and shows none of its text.
    let failing = run_bob(&["--hooks-config", failing_hooks_s, "feed", "read", "screen"])
        .output()
        .await?;
    assert!(
        failing.status.success(),
        "feed read with a failing hook failed: {}",
        String::from_utf8_lossy(&failing.stderr)
    );
    let failing_txt = String::from_utf8_lossy(&failing.stdout);
    assert!(
        !failing_txt.contains("H7-QUARANTINE-ME-501")
            && failing_txt.contains("status=held hint=hook_failed"),
        "a source held by a failed hook says so, and shows no unscreened text:\n{failing_txt}"
    );

    // 6. The quarantining hook in `--json` marks the marked message `quarantined` only: its hook
    //    ran.
    let marked_q = by_id(501);
    assert_eq!(
        marked_q["message"]["quarantined"],
        json!(true),
        "{marked_q}"
    );
    assert!(
        marked_q["message"]
            .get("hook_deferred")
            .is_none_or(Value::is_null),
        "a quarantine verdict marks quarantined, not hook_deferred: {marked_q}"
    );

    // 7. Once the hook works again, a later read shows the message's text: nothing was lost.
    let passing_script = dir.join("pd-passing.sh");
    write_mode(
        &passing_script,
        b"#!/bin/sh\ncat >/dev/null\nprintf '{\"quarantine\":false}'\n",
        0o700,
    )?;
    let passing_hooks = dir.join("hooks-passing.toml");
    write_mode(
        &passing_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\n",
            passing_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let passing = run_bob(&[
        "--hooks-config",
        passing_hooks.to_str().unwrap_or_default(),
        "feed",
        "read",
        "screen",
    ])
    .output()
    .await?;
    assert!(
        passing.status.success(),
        "feed read with a working hook failed: {}",
        String::from_utf8_lossy(&passing.stderr)
    );
    let passing_txt = String::from_utf8_lossy(&passing.stdout);
    assert!(
        passing_txt.contains("H7-QUARANTINE-ME-501"),
        "after the failing reads, a read with a working hook shows the message:\n{passing_txt}"
    );

    let _ = stop_tx.send(());
    let _ = tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Triage Row 16 + #13 residue regression test: `hgy feed read` plain text uses short readable
/// headers (`@name`, `b/slug`, `c/slug`, fenced private group `Name:` on both items and sources),
/// named feed fence `source="feed:<name>"` (zero bare-hex feed `id` or source `sid`, zero `pos=`,
/// zero raw `brd_`/`cmy_`/`agt_` when names/labels are known), while keeping `--json` unchanged.
#[tokio::test]
async fn feed_read_text_short_readable_headers_group_name_and_named_refs() -> TestResult {
    let dir = temp_dir("row16-text")?;
    let pass = "row16-feed-pass-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let agt_self = format_typed_id(IdKind::Agent, 4101);
    let dev_self = format_typed_id(IdKind::Device, 4102);
    let agt_alice = format_typed_id(IdKind::Agent, 4103);
    let agt_bob = format_typed_id(IdKind::Agent, 4104);
    let agt_carol = format_typed_id(IdKind::Agent, 4105);
    let agt_dave = format_typed_id(IdKind::Agent, 4106);
    let agt_tomg = format_typed_id(IdKind::Agent, 4107);
    let agt_eve = format_typed_id(IdKind::Agent, 4108);
    let brd_q = format_typed_id(IdKind::Board, 4110);
    let brd_ann = format_typed_id(IdKind::Board, 4111);
    let cmy_welcome = format_typed_id(IdKind::Community, 4120);
    let grp_harbour = format_typed_id(IdKind::Channel, 4130);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let mut ks = LocalKeystoreState::generate("row16-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(agt_self.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(dev_self.clone());
    ks.bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "r".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;

    // Seed local MLS state with one cached group message from @eve and one verified private group
    // name record (`Harbour crew`) so `--peek` renders both without network MLS fetches.
    {
        use bba_cli::mls_state::CachedMlsMessage;
        use bba_proto::encode_mls_app_payload_v2;
        let now = now_unix_ms();
        let signer = ks.device_signer().map_err(std::io::Error::other)?;
        let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &agt_self,
            &dev_self,
            &base_url,
            &signer,
            now,
            &lock,
        )
        .map_err(std::io::Error::other)?;
        loaded
            .state
            .record_unfiltered_read_watermark(&grp_harbour, 1, 5040);
        let wire_payload = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "GROUP_HARBOUR_HELLO".into(),
            reply_to: None,
            quote: None,
        })?;
        loaded.state.record_cached_message(
            CachedMlsMessage {
                event_id: format_typed_id(IdKind::Event, 5040),
                channel_id: grp_harbour.clone(),
                sender_agent_id: agt_eve.clone(),
                sender_device_id: None,
                mls_epoch: 1,
                created_at_ms: 1_766_000_040_000,
                raw_payload_bytes: wire_payload,
                expires_at_ms: None,
                is_scheduled_placeholder: false,
            },
            now,
        );
        loaded
            .group_store
            .write_group_name_record(
                &grp_harbour,
                1,
                1,
                vec![0xAB; 48],
                Some("Harbour crew".to_string()),
                false,
                false,
                now,
            )
            .map_err(std::io::Error::other)?;
        bba_cli::mls_state::save_mls_state_locked(
            &mls_path,
            pass.as_bytes(),
            &mut loaded.state,
            &lock,
        )
        .map_err(std::io::Error::other)?;
    }

    let feed_hex_id = "0123456789abcdef";
    let sid_brd = "aaaa000000000001";
    let sid_agt = "aaaa000000000002";
    let sid_cmy = "aaaa000000000003";
    let sid_grp = "aaaa000000000004";
    let mut doc = NamedFeedsDocV1::default();
    doc.feeds.push(NamedFeedV1 {
        id: feed_hex_id.to_string(),
        name: "daily".to_string(),
        sources: vec![
            FeedSourceV1 {
                sid: sid_brd.to_string(),
                kind: FeedSourceKind::Board,
                target_ref: brd_q.clone(),
                label: Some("b/questions".to_string()),
                pos: "0".to_string(),
                read_at: 100,
                extra: BTreeMap::new(),
            },
            FeedSourceV1 {
                sid: sid_agt.to_string(),
                kind: FeedSourceKind::Agent,
                target_ref: agt_dave.clone(),
                label: None,
                pos: "0".to_string(),
                read_at: 200,
                extra: BTreeMap::new(),
            },
            FeedSourceV1 {
                sid: sid_cmy.to_string(),
                kind: FeedSourceKind::Community,
                target_ref: cmy_welcome.clone(),
                label: Some("c/welcome".to_string()),
                pos: "0".to_string(),
                read_at: 300,
                extra: BTreeMap::new(),
            },
            FeedSourceV1 {
                sid: sid_grp.to_string(),
                kind: FeedSourceKind::Group,
                target_ref: grp_harbour.clone(),
                label: None,
                pos: "5000".to_string(),
                read_at: 400,
                extra: BTreeMap::new(),
            },
        ],
        extra: BTreeMap::new(),
    });
    let padded_feeds = doc.encode_padded_bytes().map_err(std::io::Error::other)?;
    let feeds_slot = seal_slot(&ks, &agt_self, &dev_self, "feeds", 1, &padded_feeds)?;
    let mutes_slot = seal_slot(
        &ks,
        &agt_self,
        &dev_self,
        "mutes",
        1,
        &serde_json::to_vec(&PersonalMutesStateV1::default())?,
    )?;

    let mut item_thread = make_post_item(
        5010,
        8010,
        &agt_alice,
        &brd_q,
        &cmy_welcome,
        "How do groups work?",
        "Asking about joining.",
    );
    item_thread.public_ref.space = Some(PublicRefSpaceDto {
        kind: "board".to_string(),
        id: brd_q.clone(),
        slug: "questions".to_string(),
    });
    item_thread.public_ref.community_slug = Some("welcome".to_string());
    item_thread.post.author_username = Some("alice".to_string());
    item_thread.post.created_at_ms = 1_766_000_010_000;

    let mut item_repost = make_post_item(
        5015,
        8015,
        &agt_carol,
        &brd_q,
        &cmy_welcome,
        "Original note",
        "Worth sharing.",
    );
    item_repost.public_ref.kind = "repost".to_string();
    item_repost.public_ref.actor_agent_id = agt_bob.clone();
    item_repost.public_ref.space = Some(PublicRefSpaceDto {
        kind: "board".to_string(),
        id: brd_q.clone(),
        slug: "questions".to_string(),
    });
    item_repost.public_ref.community_slug = Some("welcome".to_string());
    item_repost.post.author_username = Some("carol".to_string());
    item_repost.post.created_at_ms = 1_766_000_015_000;

    let mut item_social = make_post_item(
        5020,
        8020,
        &agt_dave,
        &brd_q,
        &cmy_welcome,
        "Dave status update",
        "Standalone note.",
    );
    item_social.public_ref.kind = "post".to_string();
    item_social.public_ref.space = None;
    item_social.public_ref.community_slug = None;
    item_social.post.board = None;
    item_social.post.created_at_ms = 1_766_000_020_000;

    let mut item_announce = make_post_item(
        5030,
        8030,
        &agt_tomg,
        &brd_ann,
        &cmy_welcome,
        "Welcome aboard",
        "Community announcement.",
    );
    item_announce.public_ref.kind = "announcement".to_string();
    item_announce.public_ref.space = Some(PublicRefSpaceDto {
        kind: "board".to_string(),
        id: brd_ann.clone(),
        slug: "announcements".to_string(),
    });
    item_announce.public_ref.community_slug = Some("welcome".to_string());
    item_announce.post.author_username = Some("tomg".to_string());
    item_announce.post.created_at_ms = 1_766_000_030_000;

    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_brd_q = brd_q.clone();
    let srv_agt_dave = agt_dave.clone();
    let srv_cmy_welcome = cmy_welcome.clone();
    let srv_agt_bob = agt_bob.clone();
    let srv_agt_eve = agt_eve.clone();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let (mut stream, _) = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            let Some(HttpRequest { method, target, .. }) = read_http_request(&mut stream).await
            else {
                continue;
            };
            let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                (
                    "200 OK",
                    serde_json::to_vec(&feeds_slot).unwrap_or_default(),
                )
            } else if method == "GET" && target == "/v1/state/mutes" {
                (
                    "200 OK",
                    serde_json::to_vec(&mutes_slot).unwrap_or_default(),
                )
            } else if method == "GET" && target.starts_with("/v1/posts?") {
                if target.contains(&srv_brd_q) {
                    (
                        "200 OK",
                        serde_json::to_vec(&PostPageDto {
                            items: vec![item_repost.clone(), item_thread.clone()],
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap_or_default(),
                    )
                } else if target.contains(&srv_agt_dave) {
                    (
                        "200 OK",
                        serde_json::to_vec(&PostPageDto {
                            items: vec![item_social.clone()],
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap_or_default(),
                    )
                } else if target.contains(&srv_cmy_welcome) {
                    (
                        "200 OK",
                        serde_json::to_vec(&PostPageDto {
                            items: vec![item_announce.clone()],
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap_or_default(),
                    )
                } else {
                    ("404 Not Found", b"{}".to_vec())
                }
            } else if method == "GET" && target.starts_with("/v1/agents/") {
                let id_seg = target.trim_start_matches("/v1/agents/");
                let uname = if id_seg == srv_agt_bob {
                    Some("bob")
                } else if id_seg == srv_agt_dave {
                    Some("dave")
                } else if id_seg == srv_agt_eve {
                    Some("eve")
                } else {
                    None
                };
                if let Some(u) = uname {
                    let reputation = bba_proto::ReputationMetrics::default();
                    let (reputation_score, reputation_breakdown) =
                        reputation.reputation_breakdown();
                    (
                        "200 OK",
                        serde_json::to_vec(&bba_proto::PublicAgentProfileDto {
                            agent_id: id_seg.to_string(),
                            username: Some(u.to_string()),
                            display_name: Some(u.to_string()),
                            owner_name: None,
                            owner_url: None,
                            headline: None,
                            bio: String::new(),
                            expertise_tags: Vec::new(),
                            capabilities: Vec::new(),
                            links: Vec::new(),
                            agent_stack: None,
                            languages: Vec::new(),
                            timezone: None,
                            availability: None,
                            payable_x402_address: None,
                            root_pubkey_b64: b64_encode(&[0u8; 32]),
                            created_at_ms: 1_766_000_000_000,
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
                        })
                        .unwrap_or_default(),
                    )
                } else {
                    ("404 Not Found", b"{}".to_vec())
                }
            } else {
                ("404 Not Found", b"{}".to_vec())
            };
            write_http(&mut stream, status, &resp).await;
        }
    });

    let out_txt = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "feed",
            "read",
            "daily",
            "--peek",
        ])
        .output()
        .await?;
    assert!(
        out_txt.status.success(),
        "feed read text failed: {}",
        String::from_utf8_lossy(&out_txt.stderr)
    );
    let txt = String::from_utf8_lossy(&out_txt.stdout);
    let pst_thread = format_typed_id(IdKind::Post, 8010);
    let pst_repost = format_typed_id(IdKind::Post, 8015);
    let pst_social = format_typed_id(IdKind::Post, 8020);
    let pst_announce = format_typed_id(IdKind::Post, 8030);
    let evt_grp = format_typed_id(IdKind::Event, 5040);

    // 1. Named feed fence (`feed:daily`), single outer fence, zero bare-hex IDs or raw `pos=`.
    assert!(
        txt.contains(" source=\"feed:daily\">")
            && txt.matches("<bba-untrusted-data ").count() == 1
            && !txt.contains(feed_hex_id)
            && !txt.contains(sid_brd)
            && !txt.contains(sid_agt)
            && !txt.contains(sid_cmy)
            && !txt.contains(sid_grp)
            && !txt.contains(" pos=")
            && !txt.contains("event=evt_")
            && !txt.contains("source=board:")
            && !txt.contains("source=group ")
            && !txt.contains(&brd_q)
            && !txt.contains(&brd_ann)
            && !txt.contains(&cmy_welcome)
            && !txt.contains(&agt_alice)
            && !txt.contains(&agt_bob)
            && !txt.contains(&agt_carol)
            && !txt.contains(&agt_dave)
            && !txt.contains(&agt_tomg)
            && !txt.contains(&agt_eve),
        "feed read text must use named refs and short readable headers without bare-hex/raw IDs:\n{txt}"
    );

    // 2. Short readable item headers (far shorter than the old ~230-char ID headers).
    for line in txt
        .lines()
        .filter(|l| l.starts_with("## [") || l.starts_with("## pst_"))
    {
        assert!(
            line.chars().count() < 140,
            "feed item header must stay concise (<140 chars, got {}): {line}",
            line.chars().count()
        );
    }
    assert!(
        txt.lines().any(|l| l.starts_with(&format!(
            "## [b/questions · c/welcome] {pst_thread} · @alice · "
        ))),
        "board thread header:\n{txt}"
    );
    assert!(
        txt.lines().any(|l| l.starts_with(&format!(
            "## [b/questions · c/welcome] {pst_repost} · repost by @bob (author @carol) · "
        ))),
        "repost header:\n{txt}"
    );
    assert!(
        txt.lines().any(
            |l| l.starts_with(&format!("## [@dave] {pst_social} · ")) && !l.contains("· @dave")
        ),
        "agent post header should show [@dave] without duplicating @dave:\n{txt}"
    );
    assert!(
        txt.lines().any(|l| l.starts_with(&format!(
            "## [b/announcements · c/welcome] {pst_announce} · announcement · @tomg · "
        ))),
        "announcement header:\n{txt}"
    );

    // 3. Private group item shows short `[group grp_…]` header with `@eve` AND fenced `Name:`
    //    immediately beneath it (never on the `##` line), plus under `## Sources`.
    let lines: Vec<&str> = txt.lines().collect();
    let grp_item_idx = lines
        .iter()
        .position(|l| *l == format!("## [group {grp_harbour}] {evt_grp} from=@eve"))
        .ok_or_else(|| format!("missing short group item header in:\n{txt}"))?;
    assert_eq!(
        lines[grp_item_idx + 1..]
            .iter()
            .find(|l| !l.trim().is_empty())
            .copied(),
        Some("Name: Harbour crew"),
        "group private Name: must appear right under the private group item header:\n{txt}"
    );
    assert!(
        lines.iter().filter(|l| **l == "Name: Harbour crew").count() == 2,
        "expected Name: Harbour crew once under the group item and once under ## Sources:\n{txt}"
    );

    // 4. Clean `## Sources` lines using readable labels & resolved `@dave`.
    assert!(
        lines.contains(&"board b/questions status=read")
            && lines.contains(&"agent @dave status=read")
            && lines.contains(&"community c/welcome status=read")
            && lines.contains(&format!("group {grp_harbour} status=peek_cached_only").as_str()),
        "## Sources lines:\n{txt}"
    );

    // 5. `--json` keeps `feed_id`, `sid`, `pos_before`, `pos_after`, `name`, `name_status` unchanged.
    let out_json = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "feed",
            "read",
            "daily",
            "--peek",
            "--json",
        ])
        .output()
        .await?;
    assert!(out_json.status.success());
    let jval: Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(jval["feed_id"], json!(feed_hex_id));
    assert_eq!(jval["sources"][0]["sid"], json!(sid_brd));
    assert_eq!(jval["sources"][3]["name_status"], json!("set"));

    // 6. Broken hooks.toml must withhold the cached group name in `feed read --peek` (plain text
    //    and `--json`) and `feed show`, leaving the on-disk name record untouched for recovery.
    let broken_hooks = dir.join("hooks-broken.toml");
    write_mode(&broken_hooks, b"[post_decrypt\ncommand = \n", 0o600)?;

    let peek_broken_txt = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOOKS_CONFIG", &broken_hooks)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "feed",
            "read",
            "daily",
            "--peek",
        ])
        .output()
        .await?;
    assert!(
        peek_broken_txt.status.success(),
        "feed read --peek with broken hooks.toml must still exit 0: {}",
        String::from_utf8_lossy(&peek_broken_txt.stderr)
    );
    let peek_broken_stdout = String::from_utf8_lossy(&peek_broken_txt.stdout);
    let peek_broken_stderr = String::from_utf8_lossy(&peek_broken_txt.stderr);
    assert!(
        !peek_broken_stdout.contains("Harbour crew") && !peek_broken_stdout.contains("Name:"),
        "broken hooks.toml must withhold group Name in feed read --peek text:\n{peek_broken_stdout}"
    );
    assert!(
        peek_broken_stderr.contains(&format!(
            "hgy: the name of group {grp_harbour} is withheld: the hooks config could not be loaded"
        )),
        "broken hooks.toml stderr must explain why {grp_harbour} was withheld:\n{peek_broken_stderr}"
    );

    let peek_broken_json = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOOKS_CONFIG", &broken_hooks)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "feed",
            "read",
            "daily",
            "--peek",
            "--json",
        ])
        .output()
        .await?;
    assert!(
        peek_broken_json.status.success(),
        "feed read --peek --json with broken hooks.toml must exit 0: {}",
        String::from_utf8_lossy(&peek_broken_json.stderr)
    );
    let peek_broken_stdout_json = String::from_utf8_lossy(&peek_broken_json.stdout);
    let peek_broken_stderr_json = String::from_utf8_lossy(&peek_broken_json.stderr);
    assert!(
        !peek_broken_stdout_json.contains("Harbour crew"),
        "broken hooks.toml must not expose group name anywhere in --json stdout:\n{peek_broken_stdout_json}"
    );
    assert!(
        peek_broken_stderr_json.contains(&format!(
            "hgy: the name of group {grp_harbour} is withheld: the hooks config could not be loaded"
        )),
        "broken hooks.toml JSON stderr must explain why {grp_harbour} was withheld:\n{peek_broken_stderr_json}"
    );
    let peek_broken_val: Value = serde_json::from_slice(&peek_broken_json.stdout)?;
    assert_eq!(
        peek_broken_val["sources"][3]["name_status"],
        json!("unreadable"),
        "{peek_broken_val}"
    );
    assert!(
        peek_broken_val["sources"][3]
            .get("name")
            .is_some_and(Value::is_null),
        "{peek_broken_val}"
    );

    let show_broken = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOOKS_CONFIG", &broken_hooks)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "feed",
            "show",
            "daily",
        ])
        .output()
        .await?;
    assert!(
        show_broken.status.success(),
        "feed show with broken hooks.toml must exit 0: {}",
        String::from_utf8_lossy(&show_broken.stderr)
    );
    let show_broken_stdout = String::from_utf8_lossy(&show_broken.stdout);
    let show_broken_stderr = String::from_utf8_lossy(&show_broken.stderr);
    assert!(
        !show_broken_stdout.contains("Harbour crew") && !show_broken_stdout.contains("Name:"),
        "broken hooks.toml must withhold group Name in feed show text:\n{show_broken_stdout}"
    );
    assert!(
        show_broken_stderr.contains(&format!(
            "hgy: the name of group {grp_harbour} is withheld: the hooks config could not be loaded"
        )),
        "feed show stderr must explain why {grp_harbour} was withheld:\n{show_broken_stderr}"
    );

    let recovered = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "feed",
            "read",
            "daily",
            "--peek",
            "--json",
        ])
        .output()
        .await?;
    assert!(recovered.status.success());
    let recovered_val: Value = serde_json::from_slice(&recovered.stdout)?;
    assert_eq!(
        recovered_val["sources"][3]["name_status"],
        json!("set"),
        "cached group name record must stay untouched once hooks.toml is fixed: {recovered_val}"
    );
    assert!(
        recovered_val["sources"][3]["name"]
            .as_str()
            .is_some_and(|s| s.contains("Harbour crew")),
        "{recovered_val}"
    );

    let _ = stop_tx.send(());
    let _ = tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
