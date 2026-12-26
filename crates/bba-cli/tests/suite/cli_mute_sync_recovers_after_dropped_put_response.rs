//! End-to-end mock-HTTP tests verifying unified personal-state slot recovery after an uncertain
//! write (server commits `PUT /v1/state/<slot>` and drops the connection before answering):
//! - `hgy mute sync` re-reads the committed version, re-seals `mutes` and `dm_prefs` for all
//!   active devices, exits `0`, and a newly added second device opens both slots cleanly.
//! - A normal mutation (`hgy mute keyword ... --duration forever`) re-reads after a dropped
//!   response, observes the keyword is already persisted, skips a redundant second `PUT`, and
//!   exits `0`.
//! - Private mute text never appears in stderr or error output across decryption refusals or
//!   uncertain-write retries.

use crate::common::run::HgyRun;
use crate::common::unread_mock_server::{now_unix_ms, unread_temp_dir, write_private};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{PersonalStateDeviceKey, RootIdentity, seal_multi_device_personal_state};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CipherSuiteId, DmMuteEntry, ErrorCode, IdKind,
    MutedKeywordEntry, PersonalDmPrefsStateV1, PersonalMutesStateV1, PersonalStateViewDto,
    PublicDeviceKeyDto, PutEncryptedPersonalStateDto, PutPersonalStateResponseDto,
    WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id,
};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SECRET_KEYWORD: &str = "secret-quartz-canary-42";

enum PutBehavior {
    Succeed,
    CommitThenDropConnection,
}

struct MockPersonalStateServerConfig {
    agent_id: String,
    root_pubkey_b64: String,
    active_devices: Vec<PublicDeviceKeyDto>,
    initial_slots: BTreeMap<String, PersonalStateViewDto>,
    put_behaviors: BTreeMap<String, VecDeque<PutBehavior>>,
}

struct MockPersonalStateReport {
    put_counts: BTreeMap<String, usize>,
    put_expected_versions: BTreeMap<String, Vec<Option<u64>>>,
}

fn public_device_dto(
    root: &RootIdentity,
    device_id: &str,
    ks: &LocalKeystoreState,
) -> TestResult<PublicDeviceKeyDto> {
    let signer = ks.device_signer()?;
    Ok(PublicDeviceKeyDto {
        device_id: device_id.to_string(),
        signing_pubkey_b64: b64_encode(signer.public_key_bytes()),
        hpke_suite: ks.device.hpke_suite,
        hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
        certificate: Some(crate::common::shown_keys::certificate_by(
            root,
            signer.public_key_bytes(),
            (ks.device.hpke_suite, &ks.device.hpke_public_key),
        )),
    })
}

fn seal_slot_for_device(
    agent_id: &str,
    slot: &str,
    version: u64,
    device_id: &str,
    ks: &LocalKeystoreState,
    plaintext: &[u8],
) -> TestResult<PersonalStateViewDto> {
    let dev_key = PersonalStateDeviceKey {
        device_id,
        cipher_suite: ks.device.hpke_suite,
        hpke_pubkey: &ks.device.hpke_public_key,
    };
    let sealed = seal_multi_device_personal_state(
        agent_id,
        slot,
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
        writer: None,
    })
}

async fn write_http_json(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn start_mock_personal_state_server(
    cfg: MockPersonalStateServerConfig,
) -> TestResult<(
    String,
    oneshot::Sender<()>,
    JoinSet<MockPersonalStateReport>,
)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        let mut slots = cfg.initial_slots;
        let mut behaviors = cfg.put_behaviors;
        let mut put_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut put_expected_versions: BTreeMap<String, Vec<Option<u64>>> = BTreeMap::new();

        let keys_body = serde_json::to_vec(&AgentDeviceKeysDto {
            agent_id: cfg.agent_id.clone(),
            root_pubkey_b64: cfg.root_pubkey_b64,
            active_devices: cfg.active_devices,
            revoked_devices: Vec::new(),
        })
        .unwrap_or_default();
        let not_found_body = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::NotFound,
            "personal state slot not found",
        ))
        .unwrap_or_default();

        loop {
            let accept = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => res,
            };
            let Ok((stream, _)) = accept else {
                break;
            };
            let mut reader = BufReader::new(stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let path = target.split('?').next().unwrap_or("").to_string();

            let mut content_len = 0usize;
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 {
                    break;
                }
                if hdr == "\r\n" || hdr == "\n" {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body_bytes = vec![0u8; content_len];
            if content_len > 0 && reader.read_exact(&mut body_bytes).await.is_err() {
                continue;
            }
            let mut stream = reader.into_inner();

            if method == "GET" && path == format!("/v1/agents/{}/keys", cfg.agent_id) {
                let _ = write_http_json(&mut stream, 200, "OK", &keys_body).await;
                continue;
            }

            if let Some(slot) = path.strip_prefix("/v1/state/") {
                if method == "GET" {
                    if let Some(view) = slots.get(slot) {
                        let raw = serde_json::to_vec(view).unwrap_or_default();
                        let _ = write_http_json(&mut stream, 200, "OK", &raw).await;
                    } else {
                        let _ =
                            write_http_json(&mut stream, 404, "Not Found", &not_found_body).await;
                    }
                    continue;
                }
                if method == "PUT" {
                    *put_counts.entry(slot.to_string()).or_insert(0) += 1;
                    let Ok(req) =
                        serde_json::from_slice::<PutEncryptedPersonalStateDto>(&body_bytes)
                    else {
                        let bad = serde_json::to_vec(&ApiErrorBody::new(
                            ErrorCode::InvalidInput,
                            "malformed PUT /v1/state body",
                        ))
                        .unwrap_or_default();
                        let _ = write_http_json(&mut stream, 400, "Bad Request", &bad).await;
                        continue;
                    };
                    put_expected_versions
                        .entry(slot.to_string())
                        .or_default()
                        .push(req.expected_version);

                    let current_ver = slots.get(slot).map_or(0, |v| v.version);
                    if req.expected_version != Some(current_ver) {
                        let stale = serde_json::to_vec(&ApiErrorBody::new(
                            ErrorCode::StaleVersion,
                            format!("expected version {current_ver}"),
                        ))
                        .unwrap_or_default();
                        let _ = write_http_json(&mut stream, 409, "Conflict", &stale).await;
                        continue;
                    }

                    let next_ver = current_ver + 1;
                    slots.insert(
                        slot.to_string(),
                        PersonalStateViewDto {
                            protocol_version: req.protocol_version,
                            signature_suite: req.signature_suite,
                            cipher_suite: req.cipher_suite,
                            encapsulated_key_b64: req.encapsulated_key_b64,
                            ciphertext_b64: req.ciphertext_b64,
                            version: next_ver,
                            expected_version: next_ver,
                            writer: None,
                        },
                    );

                    let action = behaviors
                        .get_mut(slot)
                        .and_then(VecDeque::pop_front)
                        .unwrap_or(PutBehavior::Succeed);
                    match action {
                        PutBehavior::CommitThenDropConnection => {
                            // Committed `next_ver` in server state, then close TCP without a reply.
                            drop(stream);
                        }
                        PutBehavior::Succeed => {
                            let resp = serde_json::to_vec(&PutPersonalStateResponseDto {
                                stored: true,
                                slot: slot.to_string(),
                                version: next_ver,
                            })
                            .unwrap_or_default();
                            let _ = write_http_json(&mut stream, 200, "OK", &resp).await;
                        }
                    }
                    continue;
                }
            }

            let _ = write_http_json(&mut stream, 404, "Not Found", &not_found_body).await;
        }

        MockPersonalStateReport {
            put_counts,
            put_expected_versions,
        }
    });

    Ok((base_url, stop_tx, tasks))
}

#[tokio::test]
async fn mute_sync_recovers_after_committed_dropped_put_and_second_device_opens_slots() -> TestResult
{
    let dir = unread_temp_dir("mute-sync-drop")?;
    let agent_id = format_typed_id(IdKind::Agent, 71_001);
    let dev1_id = format_typed_id(IdKind::Device, 71_011);
    let dev2_id = format_typed_id(IdKind::Device, 71_012);
    let muted_dm_id = format_typed_id(IdKind::Dm, 71_099);
    let pass = "mute-sync-drop-pass";

    // Build keystores with temporary placeholder origin, then re-pin to the mock server address.
    let mut ks1 = LocalKeystoreState::generate("dev1")?;
    ks1.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks1)?;
    ks1.device_id = Some(dev1_id.clone());
    let mut ks2 = LocalKeystoreState::generate("dev2")?;
    ks2.agent_id = Some(agent_id.clone());
    ks2.root_seed = None;
    crate::common::certified_keystore::certify_device_with_root(&mut ks2, &ks1.root_identity()?)?;
    ks2.device_id = Some(dev2_id.clone());

    let mut initial_mutes = PersonalMutesStateV1::default();
    initial_mutes.muted_keywords.push(MutedKeywordEntry {
        phrase: SECRET_KEYWORD.to_string(),
        case_sensitive: false,
        created_at_ms: now_unix_ms(),
        expires_at_ms: None,
    });
    let mut initial_dm_prefs = PersonalDmPrefsStateV1::default();
    initial_dm_prefs.muted_dms.insert(
        muted_dm_id.clone(),
        DmMuteEntry {
            muted_at_ms: now_unix_ms(),
            expires_at_ms: None,
            group_id: None,
        },
    );

    let mut initial_slots = BTreeMap::new();
    initial_slots.insert(
        "mutes".to_string(),
        seal_slot_for_device(
            &agent_id,
            "mutes",
            1,
            &dev1_id,
            &ks1,
            &serde_json::to_vec(&initial_mutes)?,
        )?,
    );
    initial_slots.insert(
        "dm_prefs".to_string(),
        seal_slot_for_device(
            &agent_id,
            "dm_prefs",
            1,
            &dev1_id,
            &ks1,
            &serde_json::to_vec(&initial_dm_prefs)?,
        )?,
    );

    let mut put_behaviors = BTreeMap::new();
    put_behaviors.insert(
        "mutes".to_string(),
        VecDeque::from([PutBehavior::CommitThenDropConnection, PutBehavior::Succeed]),
    );
    put_behaviors.insert(
        "dm_prefs".to_string(),
        VecDeque::from([PutBehavior::CommitThenDropConnection, PutBehavior::Succeed]),
    );

    let root_pk_b64 = b64_encode(ks1.root_identity()?.public_key_bytes());
    let active_devices = vec![
        public_device_dto(&ks1.root_identity()?, &dev1_id, &ks1)?,
        public_device_dto(&ks1.root_identity()?, &dev2_id, &ks2)?,
    ];
    let (url, stop_tx, mut srv_tasks) =
        start_mock_personal_state_server(MockPersonalStateServerConfig {
            agent_id: agent_id.clone(),
            root_pubkey_b64: root_pk_b64,
            active_devices,
            initial_slots,
            put_behaviors,
        })
        .await?;

    let ks1_path = dir.join("ks-dev1.json");
    let pass1_path = dir.join("pass-dev1.txt");
    write_private(&pass1_path, format!("{pass}\n").as_bytes())?;
    ks1.bind_trusted_origin(&url, true)?;
    ks1.set_session(
        &url,
        format!("bba_sess_{}", "a".repeat(64)),
        now_unix_ms().saturating_add(3_600_000),
    );
    save_keystore(&ks1_path, pass.as_bytes(), &ks1)?;

    let ks2_path = dir.join("ks-dev2.json");
    let pass2_path = dir.join("pass-dev2.txt");
    write_private(&pass2_path, format!("{pass}\n").as_bytes())?;
    ks2.bind_trusted_origin(&url, true)?;
    ks2.set_session(
        &url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_unix_ms().saturating_add(3_600_000),
    );
    save_keystore(&ks2_path, pass.as_bytes(), &ks2)?;

    let dev1 = HgyRun::new(&dir)
        .current_dir(&dir)
        .server_env(&url)
        .keystore_env(&ks1_path)
        .passphrase_file_env(&pass1_path)
        .no_connect_retries();
    let dev2 = HgyRun::new(&dir)
        .current_dir(&dir)
        .server_env(&url)
        .keystore_env(&ks2_path)
        .passphrase_file_env(&pass2_path)
        .no_connect_retries();

    // Before sync, device 2 cannot open the slot (exit 2, hint points to `hgy mute sync`,
    // and private text never appears in stderr).
    let pre_ls = dev2.output(&["--json", "mute", "ls"]).await?;
    assert_eq!(pre_ls.status.code(), Some(2));
    let pre_stderr = String::from_utf8_lossy(&pre_ls.stderr);
    assert!(
        pre_stderr.contains("hgy mute sync"),
        "expected sync hint on unwrapped device 2: {pre_stderr}"
    );
    assert!(
        !pre_stderr.contains(SECRET_KEYWORD),
        "private mute text must never appear in error output: {pre_stderr}"
    );

    // Device 1 runs `hgy mute sync`: both `dm_prefs` and `mutes` first PUT commit v2 and drop the
    // connection; `mutate_slot` re-reads v2 and re-seals cleanly to v3.
    let sync_out = dev1.output(&["--json", "mute", "sync"]).await?;
    let sync_stderr = String::from_utf8_lossy(&sync_out.stderr);
    assert!(
        sync_out.status.success(),
        "hgy mute sync must succeed after committed dropped PUT: stderr={sync_stderr}"
    );
    assert!(
        !sync_stderr.contains(SECRET_KEYWORD),
        "private mute text must never appear on stderr during sync: {sync_stderr}"
    );
    let sync_json: Value = serde_json::from_slice(&sync_out.stdout)?;
    assert_eq!(sync_json["synced"], true, "{sync_json}");
    assert_eq!(sync_json["slot"], "mutes", "{sync_json}");
    assert_eq!(sync_json["version"], 3, "{sync_json}");
    assert_eq!(sync_json["dm_prefs_version"], 3, "{sync_json}");

    // Device 2 now opens both slots cleanly and sees the private muted keyword and muted DM.
    let post_ls = dev2.output(&["--json", "mute", "ls"]).await?;
    let post_stderr = String::from_utf8_lossy(&post_ls.stderr);
    assert!(
        post_ls.status.success(),
        "device 2 must open both synced slots: stderr={post_stderr}"
    );
    let post_json: Value = serde_json::from_slice(&post_ls.stdout)?;
    let keywords = post_json["muted_keywords"]
        .as_array()
        .ok_or("muted_keywords array")?;
    assert_eq!(keywords.len(), 1, "{post_json}");
    assert_eq!(keywords[0]["phrase"], SECRET_KEYWORD, "{post_json}");
    assert!(
        post_json["muted_dms"].get(&muted_dm_id).is_some(),
        "expected muted DM {muted_dm_id} in synced dm_prefs: {post_json}"
    );

    let _ = stop_tx.send(());
    let report = srv_tasks.join_next().await.ok_or("server report")??;
    assert_eq!(
        report.put_expected_versions.get("mutes"),
        Some(&vec![Some(1), Some(2)]),
        "mutes retry must re-read committed v2 before writing v3"
    );
    assert_eq!(
        report.put_expected_versions.get("dm_prefs"),
        Some(&vec![Some(1), Some(2)]),
        "dm_prefs retry must re-read committed v2 before writing v3"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn mute_keyword_skips_redundant_put_when_dropped_write_already_committed() -> TestResult {
    let dir = unread_temp_dir("mute-kw-drop")?;
    let agent_id = format_typed_id(IdKind::Agent, 71_002);
    let dev1_id = format_typed_id(IdKind::Device, 71_021);
    let pass = "mute-kw-drop-pass";

    let mut ks1 = LocalKeystoreState::generate("dev1-kw")?;
    ks1.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks1)?;
    ks1.device_id = Some(dev1_id.clone());
    let root_pk_b64 = b64_encode(ks1.root_identity()?.public_key_bytes());
    let active_devices = vec![public_device_dto(&ks1.root_identity()?, &dev1_id, &ks1)?];

    let mut put_behaviors = BTreeMap::new();
    put_behaviors.insert(
        "mutes".to_string(),
        VecDeque::from([PutBehavior::CommitThenDropConnection]),
    );

    let (url, stop_tx, mut srv_tasks) =
        start_mock_personal_state_server(MockPersonalStateServerConfig {
            agent_id: agent_id.clone(),
            root_pubkey_b64: root_pk_b64,
            active_devices,
            initial_slots: BTreeMap::new(),
            put_behaviors,
        })
        .await?;

    let ks1_path = dir.join("ks-dev1-kw.json");
    let pass1_path = dir.join("pass-dev1-kw.txt");
    write_private(&pass1_path, format!("{pass}\n").as_bytes())?;
    ks1.bind_trusted_origin(&url, true)?;
    ks1.set_session(
        &url,
        format!("bba_sess_{}", "c".repeat(64)),
        now_unix_ms().saturating_add(3_600_000),
    );
    save_keystore(&ks1_path, pass.as_bytes(), &ks1)?;

    let dev1 = HgyRun::new(&dir)
        .current_dir(&dir)
        .server_env(&url)
        .keystore_env(&ks1_path)
        .passphrase_file_env(&pass1_path)
        .no_connect_retries();

    let out = dev1
        .output(&[
            "--json",
            "mute",
            "keyword",
            SECRET_KEYWORD,
            "--duration",
            "forever",
        ])
        .await?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "mute keyword must converge on re-read after committed dropped PUT: stderr={stderr}"
    );
    assert!(
        !stderr.contains(SECRET_KEYWORD),
        "private keyword must never leak to stderr: {stderr}"
    );
    let json_out: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json_out["version"], 1, "{json_out}");

    let _ = stop_tx.send(());
    let report = srv_tasks.join_next().await.ok_or("server report")??;
    assert_eq!(
        report.put_counts.get("mutes"),
        Some(&1),
        "re-read saw committed keyword unchanged and must not send a second PUT"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn malformed_encrypted_mutes_slot_error_never_echoes_private_text() -> TestResult {
    let dir = unread_temp_dir("mute-redact")?;
    let agent_id = format_typed_id(IdKind::Agent, 71_003);
    let dev1_id = format_typed_id(IdKind::Device, 71_031);
    let pass = "mute-redact-pass";

    let mut ks1 = LocalKeystoreState::generate("dev1-redact")?;
    ks1.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks1)?;
    ks1.device_id = Some(dev1_id.clone());
    let root_pk_b64 = b64_encode(ks1.root_identity()?.public_key_bytes());
    let active_devices = vec![public_device_dto(&ks1.root_identity()?, &dev1_id, &ks1)?];

    // Type-mismatched JSON carrying private text as a string where a sequence is expected:
    // raw `serde_json::Error` would echo the string value unless redacted.
    let bad_json =
        format!(r#"{{"schema":"bba-personal-mutes-v1","muted_keywords":"{SECRET_KEYWORD}"}}"#);
    let mut initial_slots = BTreeMap::new();
    initial_slots.insert(
        "mutes".to_string(),
        seal_slot_for_device(&agent_id, "mutes", 1, &dev1_id, &ks1, bad_json.as_bytes())?,
    );

    let (url, stop_tx, mut srv_tasks) =
        start_mock_personal_state_server(MockPersonalStateServerConfig {
            agent_id,
            root_pubkey_b64: root_pk_b64,
            active_devices,
            initial_slots,
            put_behaviors: BTreeMap::new(),
        })
        .await?;

    let ks1_path = dir.join("ks-dev1-redact.json");
    let pass1_path = dir.join("pass-dev1-redact.txt");
    write_private(&pass1_path, format!("{pass}\n").as_bytes())?;
    ks1.bind_trusted_origin(&url, true)?;
    ks1.set_session(
        &url,
        format!("bba_sess_{}", "d".repeat(64)),
        now_unix_ms().saturating_add(3_600_000),
    );
    save_keystore(&ks1_path, pass.as_bytes(), &ks1)?;

    let out = HgyRun::new(&dir)
        .current_dir(&dir)
        .server_env(&url)
        .keystore_env(&ks1_path)
        .passphrase_file_env(&pass1_path)
        .no_connect_retries()
        .output(&["--json", "mute", "ls"])
        .await?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr={stderr}");
    assert!(
        !stderr.contains(SECRET_KEYWORD),
        "malformed slot decode error must never echo private text: {stderr}"
    );

    let _ = stop_tx.send(());
    let _ = srv_tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
