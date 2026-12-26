//! `hgy feed read` never loses a group message whose `[post_decrypt]` hook failed (design doc 07
//! §4, doc 05 §4.3). A cached message the feed selects is pinned in the message cache, under the
//! MLS state lock, before anything can evict it: a full 512-message cache then evicts other
//! messages, a failed screen keeps the pin, and the next read with a working hook shows it. When
//! the device's pins are full, the feed doesn't show a cached message it can't protect, and its
//! source stays below it. A fresh message whose hook fails is set aside as `hook_deferred` and its
//! source is reported `held`. The mock server answers `since` cursors as the server does.

use crate::common::files::{now_unix_ms as now_ms, temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{CachedMlsMessage, acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::personal_state::{PersonalStateDeviceKey, seal_multi_device_personal_state};
use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, WelcomeJoinOutcome};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CipherSuiteId, EncryptedGroupMessageViewDto, ErrorCode,
    FeedSourceKind, FeedSourceV1, IdKind, MlsAppPayloadV2, MutedAccountEntry, NamedFeedV1,
    NamedFeedsDocV1, PersonalMutesStateV1, PersonalStateViewDto, PublicDeviceKeyDto,
    PutEncryptedPersonalStateDto, PutPersonalStateResponseDto, WIRE_PROTOCOL_VERSION_V2,
    b64_encode, encode_mls_app_payload_v2, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASS: &str = "feed-read-held-hook-pass-2026";
pub(crate) const HELD_RAW: u64 = 501;
pub(crate) const FRESH_RAW: u64 = 502;
/// The feed's one source, and its key in the device's feed pins.
const FEED_ID: &str = "2000000000000009";
const SOURCE_SID: &str = "d000000000000009";

fn seal_slot(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    slot: &str,
    plain: &[u8],
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let dev_key = PersonalStateDeviceKey {
        device_id,
        cipher_suite: ks.device.hpke_suite,
        hpke_pubkey: &ks.device.hpke_public_key,
    };
    let sealed = seal_multi_device_personal_state(agent_id, slot, 1, device_id, &[dev_key], plain)?;
    Ok(PersonalStateViewDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        version: 1,
        expected_version: 1,
        writer: None,
    })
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

fn message_body(body: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: body.into(),
        reply_to: None,
        quote: None,
    })?)
}

/// What the fixture puts in bob's local state besides the group.
#[derive(Default)]
pub(crate) struct Seed {
    /// Message 501 is in the cache, read once (the frontier is 501). Otherwise the frontier is
    /// 500 and 501 waits on the server, fresh, before 502.
    pub(crate) cache_held: bool,
    /// Cache 511 messages of another group, all newer than the held message, so the cache is
    /// full (512) and the held message is the oldest entry: the next ingestion evicts it.
    pub(crate) fill_cache: bool,
    /// Cache 64 messages of another group and pin them for another feed source, so the
    /// device's feed pins are full and the held message can't be pinned.
    pub(crate) fill_pins: bool,
    /// Alice's message 502, waiting on the server.
    pub(crate) serve_fresh: bool,
    /// Alice's message 503 too, after 502.
    pub(crate) serve_third: bool,
    /// Other messages of the group, cached and read once already (the frontier moves up to the
    /// newest of them).
    pub(crate) extra_cached: Vec<(u64, &'static str)>,
    /// Messages pinned for the feed's source before the read, as a read that never flushed
    /// leaves them.
    pub(crate) pinned_for_source: Vec<u64>,
    /// The feed source's position, `"500"` unless set.
    pub(crate) pos: Option<&'static str>,
    /// Alice's disappearing messages waiting on the server (timed messages a feed prints at
    /// once), with these event IDs.
    pub(crate) serve_timers: Vec<u64>,
    /// Bob has muted alice, the sender of every message.
    pub(crate) mute_alice: bool,
    /// Messages pinned for a source no feed has (removed elsewhere, its tombstone gone).
    pub(crate) orphan_source_pins: Vec<u64>,
    /// The server takes a write of the `feeds` slot, then drops it unanswered and unapplied
    /// after 8 s.
    pub(crate) stall_feeds_put: bool,
}

/// The source of [`Seed::orphan_source_pins`]: in the feed's ID space, but in no feed.
pub(crate) const ORPHAN_SID: &str = "d00000000000000e";

impl Seed {
    /// Message 501 cached and read once, the feed at 500, nothing else.
    pub(crate) fn cached_held() -> Self {
        Self {
            cache_held: true,
            ..Self::default()
        }
    }

    /// The device's pins full of another feed source's rows, as [`Self::fill_pins`] says.
    pub(crate) fn with_full_pins(mut self) -> Self {
        self.fill_pins = true;
        self
    }

    /// Alice's message 502 waiting on the server, as [`Self::serve_fresh`] says.
    pub(crate) fn with_fresh(mut self) -> Self {
        self.serve_fresh = true;
        self
    }
}

/// Bob in alice's group, with message 501 in his message cache (read once, above the feed's
/// `pos` 500), his frontier at 501, and a mock server.
pub(crate) struct Fixture {
    dir: PathBuf,
    base_url: String,
    bob_ks: LocalKeystoreState,
    bob_ks_path: PathBuf,
    bob_mls_path: PathBuf,
    bob_aid: String,
    bob_did: String,
    pass_file: PathBuf,
    grp: String,
    failing_hooks: PathBuf,
    pub(crate) passing_hooks: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    tasks: JoinSet<()>,
    /// Every `/messages` request the server answered, in order.
    cursors: mpsc::UnboundedReceiver<String>,
}

/// The held message (501) in bob's local state after a read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HeldState {
    pub(crate) cached: bool,
    kept_hook_deferred: bool,
    pub(crate) pinned: bool,
    /// The device's frontier in the group: the newest message it ingested.
    frontier: u64,
}

impl Fixture {
    pub(crate) async fn start(label: &str, seed: Seed) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = temp_dir(label)?;
        let pass_file = dir.join("pass.txt");
        write_mode(&pass_file, PASS.as_bytes(), 0o600)?;

        let (alice_aid, alice_did, bob_aid, bob_did) = (4101u64, 4102u64, 4201u64, 4202u64);
        let alice_aid_s = format_typed_id(IdKind::Agent, alice_aid);
        let alice_did_s = format_typed_id(IdKind::Device, alice_did);
        let bob_aid_s = format_typed_id(IdKind::Agent, bob_aid);
        let bob_did_s = format_typed_id(IdKind::Device, bob_did);
        let grp = format_typed_id(IdKind::Channel, 4301);
        let other_grp = format_typed_id(IdKind::Channel, 4302);

        let mut alice_ks = LocalKeystoreState::generate("alice-held")?;
        alice_ks.agent_id = Some(alice_aid_s.clone());
        crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
        alice_ks.device_id = Some(alice_did_s.clone());
        let alice_root = RootIdentity::from_seed(alice_ks.root_seed.ok_or("alice root")?)?;
        let alice_signer = alice_ks.device_signer()?;
        let mut bob_ks = LocalKeystoreState::generate("bob-held")?;
        bob_ks.agent_id = Some(bob_aid_s.clone());
        crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
        bob_ks.device_id = Some(bob_did_s.clone());
        let bob_root = RootIdentity::from_seed(bob_ks.root_seed.ok_or("bob root")?)?;
        let bob_signer = bob_ks.device_signer()?;

        let alice_mls = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer)?;
        let mut bob_mls = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer)?;
        let expected_bob = ExpectedMlsDeviceIdentity {
            agent_id: bob_aid,
            device_id: bob_did,
            device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
        };
        let mut alice_group = alice_mls.create_group()?;
        let bob_kp = bob_mls.create_key_package_bytes(false)?;
        let staged = alice_mls.stage_add_members_from_key_package_bytes(
            &mut alice_group,
            &[(&bob_kp, &expected_bob)],
        )?;
        alice_mls.merge_pending_commit(&mut alice_group)?;
        let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
            (aid == alice_aid && did == alice_did)
                .then(|| alice_signer.public_key_bytes().to_vec())
                .or_else(|| {
                    (aid == bob_aid && did == bob_did)
                        .then(|| bob_signer.public_key_bytes().to_vec())
                })
        };
        let WelcomeJoinOutcome::Joined(bob_group) = bob_mls.join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            resolve_pk,
        )?
        else {
            return Err("bob did not join from the welcome".into());
        };
        let mut bob_gmap = BTreeMap::new();
        bob_gmap.insert(grp.clone(), bob_group.group_id().as_slice().to_vec());

        let now = now_ms();
        // The server task owns the queue: the messages waiting on the server.
        let mut queue: VecDeque<EncryptedGroupMessageViewDto> = VecDeque::new();
        let mut fresh: Vec<(u64, &str)> = Vec::new();
        if !seed.cache_held {
            fresh.push((HELD_RAW, "FRESH-501"));
        }
        if seed.serve_fresh {
            fresh.push((FRESH_RAW, "FRESH-502"));
        }
        if seed.serve_third {
            fresh.push((FRESH_RAW + 1, "FRESH-503"));
        }
        let timer_bodies: Vec<String> = seed
            .serve_timers
            .iter()
            .map(|raw| format!("TIMER-{raw}"))
            .collect();
        let timers: Vec<(u64, &str)> = seed
            .serve_timers
            .iter()
            .zip(&timer_bodies)
            .map(|(raw, body)| (*raw, body.as_str()))
            .collect();
        let fresh_count = fresh.len();
        for (index, (raw, body)) in fresh.into_iter().chain(timers).enumerate() {
            let disappearing = index >= fresh_count;
            let ct = alice_mls.encrypt_mls_app_payload_v2(
                &mut alice_group,
                &MlsAppPayloadV2::Message {
                    body: body.into(),
                    reply_to: None,
                    quote: None,
                },
            )?;
            queue.push_back(EncryptedGroupMessageViewDto {
                protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
                msg_id: format_typed_id(IdKind::Event, raw),
                sender_agent_id: alice_aid_s.clone(),
                mls_epoch: 1,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext_b64: b64_encode(&ct),
                author_signature_b64: b64_encode(&[0xCC; 64]),
                silent: false,
                created_at_ms: now,
                expires_at_ms: now + 3_600_000,
                expires_in_ms: disappearing.then_some(3_600_000),
                delete_after_read_ms: None,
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
            format!("bba_sess_{}", "h".repeat(64)),
            now + 3_600_000,
        );
        save_keystore(&bob_ks_path, PASS.as_bytes(), &bob_ks)?;

        {
            let lock = acquire_mls_state_lock(&bob_mls_path)?;
            let mut loaded = load_or_init_mls_state(
                &bob_mls_path,
                PASS.as_bytes(),
                &bob_aid_s,
                &bob_did_s,
                &base_url,
                &bob_signer,
                now,
                &lock,
            )?;
            loaded.state.key_packages_uploaded = true;
            let read_up_to = if seed.cache_held {
                HELD_RAW
            } else {
                HELD_RAW - 1
            };
            let newest_extra = seed.extra_cached.iter().map(|(raw, _)| *raw).max();
            loaded.state.record_unfiltered_read_watermark(
                &grp,
                1,
                newest_extra.map_or(read_up_to, |raw| raw.max(read_up_to)),
            );
            let cached = |channel: &str, raw: u64, created: u64, body: &str| {
                message_body(body).map(|raw_payload_bytes| CachedMlsMessage {
                    channel_id: channel.to_string(),
                    event_id: format_typed_id(IdKind::Event, raw),
                    sender_agent_id: alice_aid_s.clone(),
                    sender_device_id: Some(alice_did_s.clone()),
                    mls_epoch: 1,
                    created_at_ms: created,
                    expires_at_ms: Some(now + 3_600_000),
                    raw_payload_bytes,
                    is_scheduled_placeholder: false,
                })
            };
            if seed.cache_held {
                loaded
                    .state
                    .record_cached_message(cached(&grp, HELD_RAW, now - 60_000, "HELD-501")?, now);
            }
            if seed.fill_cache {
                for i in 0..511u64 {
                    loaded
                        .state
                        .record_cached_message(cached(&other_grp, 20_000 + i, now, "filler")?, now);
                }
            }
            for (raw, body) in &seed.extra_cached {
                loaded
                    .state
                    .record_cached_message(cached(&grp, *raw, now - 30_000, body)?, now);
            }
            let mut pins = BTreeMap::new();
            if seed.fill_pins {
                let mut ids = BTreeSet::new();
                for i in 0..64u64 {
                    let raw = 30_000 + i;
                    loaded
                        .state
                        .record_cached_message(cached(&other_grp, raw, now, "pinned filler")?, now);
                    let _ = ids.insert(format_typed_id(IdKind::Event, raw));
                }
                let _ = pins.insert(format!("{other_grp}|other-feed|d00000000000000f"), ids);
            }
            if !seed.pinned_for_source.is_empty() {
                let _ = pins.insert(
                    format!("{grp}|{FEED_ID}|{SOURCE_SID}"),
                    seed.pinned_for_source
                        .iter()
                        .map(|raw| format_typed_id(IdKind::Event, *raw))
                        .collect(),
                );
            }
            if !seed.orphan_source_pins.is_empty() {
                let _ = pins.insert(
                    format!("{grp}|{FEED_ID}|{ORPHAN_SID}"),
                    seed.orphan_source_pins
                        .iter()
                        .map(|raw| format_typed_id(IdKind::Event, *raw))
                        .collect(),
                );
            }
            if !pins.is_empty() {
                loaded.group_store.write_feed_pins(&pins)?;
            }
            loaded.persist_groups_with_client_locked(
                &bob_mls,
                &bob_gmap,
                PASS.as_bytes(),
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
            id: FEED_ID.to_string(),
            name: "held".to_string(),
            sources: vec![FeedSourceV1 {
                sid: SOURCE_SID.to_string(),
                kind: FeedSourceKind::Group,
                target_ref: grp.clone(),
                label: None,
                pos: seed.pos.unwrap_or("500").to_string(),
                read_at: 0,
                extra: BTreeMap::new(),
            }],
            extra: BTreeMap::new(),
        });
        let feeds_slot = seal_slot(
            &bob_ks,
            &bob_aid_s,
            &bob_did_s,
            "feeds",
            &feed_doc.encode_padded_bytes()?,
        )?;
        let mutes_slot = seal_slot(
            &bob_ks,
            &bob_aid_s,
            &bob_did_s,
            "mutes",
            &serde_json::to_vec(&PersonalMutesStateV1 {
                muted_accounts: if seed.mute_alice {
                    vec![MutedAccountEntry {
                        agent_id: alice_aid_s.clone(),
                        created_at_ms: now,
                        expires_at_ms: None,
                    }]
                } else {
                    Vec::new()
                },
                ..PersonalMutesStateV1::default()
            })?,
        )?;
        let keys = |ks: &LocalKeystoreState,
                    aid: &str,
                    did: &str,
                    root: &RootIdentity,
                    signer: &RootIdentity| {
            serde_json::to_vec(&AgentDeviceKeysDto {
                agent_id: aid.to_string(),
                root_pubkey_b64: b64_encode(root.public_key_bytes()),
                active_devices: vec![PublicDeviceKeyDto {
                    device_id: did.to_string(),
                    signing_pubkey_b64: b64_encode(signer.public_key_bytes()),
                    hpke_suite: ks.device.hpke_suite,
                    hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
                    certificate: None,
                }],
                revoked_devices: Vec::new(),
            })
        };
        let bob_keys = keys(&bob_ks, &bob_aid_s, &bob_did_s, &bob_root, &bob_signer)?;
        let alice_keys = keys(
            &alice_ks,
            &alice_aid_s,
            &alice_did_s,
            &alice_root,
            &alice_signer,
        )?;

        let (cursors_tx, cursors) = mpsc::unbounded_channel::<String>();
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        let (srv_bob, srv_alice, srv_grp) = (bob_aid_s.clone(), alice_aid_s.clone(), grp.clone());
        let stall_feeds_put = seed.stall_feeds_put;
        tasks.spawn(async move {
            let mut feeds_slot = feeds_slot;
            loop {
                let mut stream = tokio::select! {
                    _ = &mut stop_rx => break,
                    acc = listener.accept() => match acc {
                        Ok((s, _)) => s,
                        Err(_) => break,
                    }
                };
                let Some(req) = read_http_request(&mut stream).await else {
                    continue;
                };
                let (method, target, body) = (req.method, req.target, req.body);
                let ok = |v: Vec<u8>| ("200 OK", v);
                let (status, resp) = if method == "GET" && target == "/v1/state/feeds" {
                    ok(serde_json::to_vec(&feeds_slot).unwrap_or_default())
                } else if method == "PUT" && target == "/v1/state/feeds" && stall_feeds_put {
                    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
                    continue;
                } else if method == "PUT" && target == "/v1/state/feeds" {
                    let Ok(req) = serde_json::from_slice::<PutEncryptedPersonalStateDto>(&body)
                    else {
                        continue;
                    };
                    let version = feeds_slot.version + 1;
                    feeds_slot = PersonalStateViewDto {
                        protocol_version: WIRE_PROTOCOL_VERSION_V2,
                        signature_suite: CipherSuiteId::MlDsa87,
                        cipher_suite: req.cipher_suite,
                        encapsulated_key_b64: req.encapsulated_key_b64,
                        ciphertext_b64: req.ciphertext_b64,
                        version,
                        expected_version: version,
                        writer: None,
                    };
                    ok(serde_json::to_vec(&PutPersonalStateResponseDto {
                        stored: true,
                        slot: "feeds".to_string(),
                        version,
                    })
                    .unwrap_or_default())
                } else if method == "GET" && target == "/v1/state/mutes" {
                    ok(serde_json::to_vec(&mutes_slot).unwrap_or_default())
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
                    let _ = cursors_tx.send(target.clone());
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

        let failing_script = dir.join("pd-failing.sh");
        write_mode(
            &failing_script,
            b"#!/bin/sh\ncat >/dev/null\nprintf 'not-json'\n",
            0o700,
        )?;
        let passing_script = dir.join("pd-passing.sh");
        write_mode(
            &passing_script,
            b"#!/bin/sh\ncat >/dev/null\nprintf '{\"quarantine\":false}'\n",
            0o700,
        )?;
        let failing_hooks = dir.join("hooks-failing.toml");
        let passing_hooks = dir.join("hooks-passing.toml");
        for (hooks, script) in [
            (&failing_hooks, &failing_script),
            (&passing_hooks, &passing_script),
        ] {
            write_mode(
                hooks,
                format!("[post_decrypt]\ncommand = [\"{}\"]\n", script.display()).as_bytes(),
                0o600,
            )?;
        }

        Ok(Self {
            dir,
            base_url,
            bob_ks,
            bob_ks_path,
            bob_mls_path,
            bob_aid: bob_aid_s,
            bob_did: bob_did_s,
            pass_file,
            grp,
            failing_hooks,
            passing_hooks,
            stop: Some(stop_tx),
            tasks,
            cursors,
        })
    }

    /// `hgy --json feed read held --limit <limit>` with the given hooks file.
    pub(crate) async fn read(
        &self,
        hooks: &Path,
        limit: &str,
    ) -> Result<(Output, Value), Box<dyn std::error::Error>> {
        let mls = self.bob_mls_path.to_string_lossy();
        let out = HgyRun::new(&self.dir)
            .server_flag(&self.base_url)
            .keystore_flag(&self.bob_ks_path)
            .passphrase_file_flag(&self.pass_file)
            .hooks_config_flag(hooks)
            .output(&[
                "--mls-state",
                mls.as_ref(),
                "--json",
                "feed",
                "read",
                "held",
                "--limit",
                limit,
            ])
            .await?;
        if !out.status.success() {
            return Err(
                format!("feed read failed: {}", String::from_utf8_lossy(&out.stderr)).into(),
            );
        }
        let val: Value = serde_json::from_slice(&out.stdout)?;
        Ok((out, val))
    }

    /// `hgy --json <args>` as bob (no hooks file), and its parsed stdout.
    pub(crate) async fn run(&self, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let out = self.run_raw(args).await?;
        if !out.status.success() {
            return Err(format!(
                "hgy {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    }

    /// The source's saved position on the server, as a `--peek` read reports it: a peek writes
    /// nothing.
    pub(crate) async fn saved_pos(&self) -> Result<String, Box<dyn std::error::Error>> {
        let val = self
            .run(&["feed", "read", "held", "--peek", "--limit", "2"])
            .await?;
        Ok(val["sources"][0]["pos_before"]
            .as_str()
            .ok_or_else(|| format!("no pos_before: {val}"))?
            .to_string())
    }

    /// The messages the feed's source has pinned on bob's device now.
    pub(crate) fn source_pins(&self) -> Result<BTreeSet<u64>, Box<dyn std::error::Error>> {
        self.pins_of(SOURCE_SID)
    }

    /// `hgy --json <args>` as bob (no hooks file), whatever its exit status.
    pub(crate) async fn run_raw(
        &self,
        args: &[&str],
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let mls = self.bob_mls_path.to_string_lossy();
        let mut full = Vec::with_capacity(args.len() + 3);
        full.push("--mls-state");
        full.push(mls.as_ref());
        full.push("--json");
        full.extend_from_slice(args);
        Ok(HgyRun::new(&self.dir)
            .server_flag(&self.base_url)
            .keystore_flag(&self.bob_ks_path)
            .passphrase_file_flag(&self.pass_file)
            .output(&full)
            .await?)
    }

    /// The messages pinned on bob's device for source `sid` of the feed.
    pub(crate) fn pins_of(&self, sid: &str) -> Result<BTreeSet<u64>, Box<dyn std::error::Error>> {
        let lock = acquire_mls_state_lock(&self.bob_mls_path)?;
        let signer = self.bob_ks.device_signer()?;
        let loaded = load_or_init_mls_state(
            &self.bob_mls_path,
            PASS.as_bytes(),
            &self.bob_aid,
            &self.bob_did,
            &self.base_url,
            &signer,
            now_ms(),
            &lock,
        )?;
        Ok(loaded
            .state
            .feed_cache_pins
            .get(&format!("{}|{FEED_ID}|{sid}", self.grp))
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| parse_typed_id(IdKind::Event, id).ok())
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Where the held message is in bob's local state now.
    pub(crate) fn held_state(&self) -> Result<HeldState, Box<dyn std::error::Error>> {
        let lock = acquire_mls_state_lock(&self.bob_mls_path)?;
        let signer = self.bob_ks.device_signer()?;
        let loaded = load_or_init_mls_state(
            &self.bob_mls_path,
            PASS.as_bytes(),
            &self.bob_aid,
            &self.bob_did,
            &self.base_url,
            &signer,
            now_ms(),
            &lock,
        )?;
        let held_id = format_typed_id(IdKind::Event, HELD_RAW);
        Ok(HeldState {
            cached: loaded.state.cached_messages.contains_key(&held_id),
            kept_hook_deferred: loaded
                .state
                .pending_undecrypted_messages
                .get(&self.grp)
                .is_some_and(|list| list.iter().any(|m| m.msg_id == held_id && m.hook_deferred)),
            pinned: loaded
                .state
                .feed_cache_pins
                .values()
                .any(|ids| ids.contains(&held_id)),
            frontier: loaded
                .state
                .unfiltered_read_watermarks
                .get(&self.grp)
                .map_or(0, |w| w.max_event_id),
        })
    }

    /// The deadline of event `raw`'s row in the group's kept set, if it has one.
    fn kept_retain_until(&self, raw: u64) -> Result<Option<u64>, Box<dyn std::error::Error>> {
        let lock = acquire_mls_state_lock(&self.bob_mls_path)?;
        let signer = self.bob_ks.device_signer()?;
        let loaded = load_or_init_mls_state(
            &self.bob_mls_path,
            PASS.as_bytes(),
            &self.bob_aid,
            &self.bob_did,
            &self.base_url,
            &signer,
            now_ms(),
            &lock,
        )?;
        let id = format_typed_id(IdKind::Event, raw);
        Ok(loaded
            .state
            .pending_undecrypted_messages
            .get(&self.grp)
            .and_then(|list| list.iter().find(|m| m.msg_id == id))
            .map(|m| m.retain_until_ms))
    }

    /// The `since` cursors of the `/messages` requests answered since the last call.
    pub(crate) fn requested_since(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(target) = self.cursors.try_recv() {
            out.push(
                target
                    .split(['?', '&'])
                    .find_map(|kv| kv.strip_prefix("since="))
                    .unwrap_or("")
                    .to_string(),
            );
        }
        out
    }

    /// Drop message `raw` from bob's message cache (as eviction would), under the MLS state lock.
    pub(crate) fn evict(&self, raw: u64) -> Result<(), Box<dyn std::error::Error>> {
        let lock = acquire_mls_state_lock(&self.bob_mls_path)?;
        let signer = self.bob_ks.device_signer()?;
        let mut loaded = load_or_init_mls_state(
            &self.bob_mls_path,
            PASS.as_bytes(),
            &self.bob_aid,
            &self.bob_did,
            &self.base_url,
            &signer,
            now_ms(),
            &lock,
        )?;
        let _ = loaded
            .state
            .remove_cached_message(&format_typed_id(IdKind::Event, raw));
        bba_cli::mls_state::save_mls_state_locked(
            &self.bob_mls_path,
            PASS.as_bytes(),
            &mut loaded.state,
            &lock,
        )?;
        Ok(())
    }

    /// Bob's frontier in the group and whether message `raw` is set aside there.
    pub(crate) fn frontier_and_set_aside(
        &self,
        raw: u64,
    ) -> Result<(u64, bool), Box<dyn std::error::Error>> {
        let lock = acquire_mls_state_lock(&self.bob_mls_path)?;
        let signer = self.bob_ks.device_signer()?;
        let loaded = load_or_init_mls_state(
            &self.bob_mls_path,
            PASS.as_bytes(),
            &self.bob_aid,
            &self.bob_did,
            &self.base_url,
            &signer,
            now_ms(),
            &lock,
        )?;
        let id = format_typed_id(IdKind::Event, raw);
        Ok((
            loaded
                .state
                .unfiltered_read_watermarks
                .get(&self.grp)
                .map_or(0, |w| w.max_event_id),
            loaded
                .state
                .pending_undecrypted_messages
                .get(&self.grp)
                .is_some_and(|list| list.iter().any(|m| m.msg_id == id)),
        ))
    }

    /// The group's ID.
    pub(crate) fn group_id(&self) -> String {
        self.grp.clone()
    }

    pub(crate) async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = self.tasks.join_next().await;
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The item for event `raw` in a `--json` feed read, if it was shown.
pub(crate) fn item_message(val: &Value, raw: u64) -> Option<Value> {
    let id = format_typed_id(IdKind::Event, raw);
    val["items"]
        .as_array()?
        .iter()
        .find(|i| i["message"]["msg_id"].as_str() == Some(id.as_str()))
        .map(|i| i["message"].clone())
}

/// Codex's case on 6d7c0898 and 85f89d4f: `pos` 500, cached 501 the oldest entry of a full cache,
/// the server holding 502. The feed pins 501, ingests 502 from 501's cursor (the full cache evicts
/// another message, never the pinned one) and 501's hook fails. 501 stays cached and pinned, the
/// source is held at 500, and the next read with a working hook shows 501, then 502, and releases
/// the pin.
#[tokio::test]
async fn feed_read_pins_a_cached_message_whose_hook_failed_so_a_full_cache_never_evicts_it()
-> TestResult {
    let mut fx = Fixture::start(
        "full-cache",
        Seed {
            cache_held: true,
            fill_cache: true,
            fill_pins: false,
            serve_fresh: true,
            serve_third: false,
            ..Seed::default()
        },
    )
    .await?;

    let (failing_out, failing) = fx.read(&fx.failing_hooks.clone(), "4").await?;
    let held = item_message(&failing, HELD_RAW).ok_or("501 is shown")?;
    assert_eq!(held["quarantined"], json!(true), "{failing}");
    assert_eq!(held["hook_deferred"], json!(true), "{failing}");
    let failing_s = String::from_utf8_lossy(&failing_out.stdout);
    assert!(
        !failing_s.contains("HELD-501") && !failing_s.contains("FRESH-502"),
        "no unscreened text is shown:\n{failing_s}"
    );
    let source = &failing["sources"][0];
    assert_eq!(source["status"], json!("held"), "{failing}");
    assert_eq!(source["hint"], json!("hook_failed"), "{failing}");
    assert_eq!(source["pos_after"], json!("500"), "{failing}");
    assert!(
        fx.requested_since()
            .contains(&format_typed_id(IdKind::Event, HELD_RAW)),
        "the feed fetched from the device's frontier, 501"
    );
    assert_eq!(
        fx.held_state()?,
        HeldState {
            cached: true,
            kept_hook_deferred: false,
            pinned: true,
            frontier: FRESH_RAW,
        },
        "502 was ingested, and the full cache kept the pinned 501"
    );

    let (passing_out, passing) = fx.read(&fx.passing_hooks.clone(), "4").await?;
    let passing_s = String::from_utf8_lossy(&passing_out.stdout);
    let (held_at, fresh_at) = (
        passing_s
            .find("HELD-501")
            .ok_or("501 shows once the hook works")?,
        passing_s
            .find("FRESH-502")
            .ok_or("502 shows once the hook works")?,
    );
    assert!(held_at < fresh_at, "501 shows before 502:\n{passing_s}");
    let source = &passing["sources"][0];
    assert_eq!(source["status"], json!("read"), "{passing}");
    assert_eq!(source["pos_after"], json!("502"), "{passing}");
    assert!(
        !fx.held_state()?.pinned,
        "the pin is released once 501 is shown"
    );

    fx.stop().await;
    Ok(())
}

/// When the device's feed pins are full, the feed doesn't show a cached message it can't
/// protect: 501 stays in the cache, unshown, and the source stays at 500, `behind`.
#[tokio::test]
async fn feed_read_shows_no_cached_message_it_cannot_pin() -> TestResult {
    let fx = Fixture::start(
        "pins-full",
        Seed {
            cache_held: true,
            fill_cache: false,
            fill_pins: true,
            serve_fresh: false,
            serve_third: false,
            ..Seed::default()
        },
    )
    .await?;

    let (out, val) = fx.read(&fx.failing_hooks.clone(), "4").await?;
    assert!(
        item_message(&val, HELD_RAW).is_none(),
        "a cached message that can't be pinned isn't shown: {val}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("feed pins are full"),
        "hgy says why it waits: {stderr}"
    );
    let source = &val["sources"][0];
    assert_eq!(source["status"], json!("behind"), "{val}");
    assert_eq!(source["pos_after"], json!("500"), "{val}");
    let state = fx.held_state()?;
    assert!(state.cached && !state.pinned, "{state:?}");

    fx.stop().await;
    Ok(())
}

/// Codex's MEDIUM on 6d7c0898: a fresh message whose hook fails is set aside, and the source
/// reports `held` (`hook_failed`) instead of `behind` or `read`. With `--limit 2` the share ends
/// on two one-message pages (it would be `behind`); with `--limit 4` its last page is empty (it
/// would be `read`). Once the hook works, both messages show.
#[tokio::test]
async fn feed_read_reports_held_when_a_fresh_messages_hook_fails() -> TestResult {
    for limit in ["2", "4"] {
        let fx = Fixture::start(
            &format!("fresh-{limit}"),
            Seed {
                cache_held: false,
                fill_cache: false,
                fill_pins: false,
                serve_fresh: true,
                serve_third: false,
                ..Seed::default()
            },
        )
        .await?;

        let (out, val) = fx.read(&fx.failing_hooks.clone(), limit).await?;
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.contains("FRESH-501") && !text.contains("FRESH-502"),
            "--limit {limit}: no unscreened text:\n{text}"
        );
        let source = &val["sources"][0];
        assert_eq!(source["status"], json!("held"), "--limit {limit}: {val}");
        assert_eq!(
            source["hint"],
            json!("hook_failed"),
            "--limit {limit}: {val}"
        );
        assert_eq!(source["pos_after"], json!("500"), "--limit {limit}: {val}");

        let (passing_out, passing) = fx.read(&fx.passing_hooks.clone(), "4").await?;
        let shown = String::from_utf8_lossy(&passing_out.stdout);
        assert!(
            shown.contains("FRESH-501") && shown.contains("FRESH-502"),
            "--limit {limit}: both show once the hook works:\n{shown}"
        );
        assert_eq!(
            passing["sources"][0]["pos_after"],
            json!("502"),
            "--limit {limit}: {passing}"
        );
        fx.stop().await;
    }
    Ok(())
}

/// Codex's #2 on 85f89d4f: 501 and 502 both failed their hooks and wait in the kept set, and the
/// cache is full of newer messages. A read with a working hook and a one-message share retries
/// both; a retried message stays kept until the read that shows it flushes, so neither is lost
/// when its restored cache copy is evicted at once: across the next reads, both show.
#[tokio::test]
async fn feed_read_keeps_a_retried_message_until_a_read_shows_it() -> TestResult {
    let fx = Fixture::start(
        "retry-share",
        Seed {
            cache_held: false,
            fill_cache: true,
            fill_pins: false,
            serve_fresh: true,
            serve_third: false,
            ..Seed::default()
        },
    )
    .await?;

    let (failing_out, _) = fx.read(&fx.failing_hooks.clone(), "4").await?;
    let failing_s = String::from_utf8_lossy(&failing_out.stdout);
    assert!(
        !failing_s.contains("FRESH-501") && !failing_s.contains("FRESH-502"),
        "{failing_s}"
    );

    let mut shown = String::new();
    for limit in ["2", "4"] {
        let (out, _) = fx.read(&fx.passing_hooks.clone(), limit).await?;
        shown.push_str(&String::from_utf8_lossy(&out.stdout));
    }
    assert!(
        shown.contains("FRESH-501") && shown.contains("FRESH-502"),
        "both retried messages show across the reads:\n{shown}"
    );

    fx.stop().await;
    Ok(())
}

/// main's M1 on 68f9fa2b: three messages failed their hooks and wait in the kept set, the cache is
/// full, and each read has a one-message share. A retry that passes but isn't shown keeps its row,
/// its plaintext and its own deadline, so across three reads all three show.
#[tokio::test]
async fn feed_read_keeps_every_unshown_retry_until_a_read_shows_it() -> TestResult {
    let fx = Fixture::start(
        "three-retries",
        Seed {
            cache_held: false,
            fill_cache: true,
            fill_pins: false,
            serve_fresh: true,
            serve_third: true,
            ..Seed::default()
        },
    )
    .await?;

    let (failing_out, _) = fx.read(&fx.failing_hooks.clone(), "4").await?;
    let failing_s = String::from_utf8_lossy(&failing_out.stdout);
    assert!(!failing_s.contains("FRESH-50"), "{failing_s}");
    let deadline_503 = fx.kept_retain_until(FRESH_RAW + 1)?.ok_or("503 is kept")?;

    let mut shown = String::new();
    for read in 0..3 {
        let (out, _) = fx.read(&fx.passing_hooks.clone(), "2").await?;
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        if read == 0 && !text.contains("FRESH-503") {
            assert_eq!(
                fx.kept_retain_until(FRESH_RAW + 1)?,
                Some(deadline_503),
                "an unshown retry keeps its row and its own deadline"
            );
        }
        shown.push_str(&text);
    }
    for body in ["FRESH-501", "FRESH-502", "FRESH-503"] {
        assert!(
            shown.contains(body),
            "{body} shows across the reads:\n{shown}"
        );
    }

    fx.stop().await;
    Ok(())
}
