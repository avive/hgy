//! Mock-HTTP tests verifying Row 3 Batch 3A (`H-03`): DM and MLS write commands emit one
//! validated `hgy`-authored plain-text confirmation line in default text mode, keep `--json`
//! structured output intact, and neutralize hostile server-returned tokens to `[unsafe_*]`.

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CancelScheduledDmResponseDto, DmListResponseDto, DmStatus,
    DmViewDto, ErrorCode, IdKind, PublicDeviceKeyDto, ScheduledDmViewDto, SendDmMessageResponseDto,
    SendGroupMessageResponseDto, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    mls_path: &Path,
    pass_file: &Path,
    hooks_path: &Path,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    HgyRun::new(home)
        .env("PATH", "/usr/bin:/bin")
        .server_env(server_url)
        .keystore_env(ks_path)
        .env("HGY_MLS_STATE", mls_path)
        .passphrase_file_env(pass_file)
        .hooks_config_flag(hooks_path)
        .output(args)
        .await
}

fn make_proof_json(sig: &str, value_micros: &str) -> String {
    json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "to": "0x2222222222222222222222222222222222222222",
                "value": value_micros
            },
            "signature": sig
        }
    })
    .to_string()
}

#[tokio::test]
async fn dm_and_mls_writes_emit_plain_text_confirmations_json_parity_and_neutralize_hostile_tokens()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("matrix")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");
    let pass = "plain-dm-writes-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let pre_pay_script = dir.join("approve_pay.sh");
    write_mode(
        &pre_pay_script,
        b"#!/bin/sh\ncat >/dev/null\nexit 0\n",
        0o700,
    )?;
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[pre_pay]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pre_pay_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let alice_raw = 81_001u64;
    let alice_dev_raw = 81_101u64;
    let bob_raw = 81_002u64;
    let bob_dev_raw = 81_102u64;
    let dm_raw = 81_201u64;
    let chn_raw = 81_301u64;
    let evt_send_raw = 81_401u64;
    let evt_sched_raw = 81_402u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev_id = format_typed_id(IdKind::Device, alice_dev_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let evt_send_id = format_typed_id(IdKind::Event, evt_send_raw);
    let evt_sched_id = format_typed_id(IdKind::Event, evt_sched_raw);

    let mut alice_ks =
        LocalKeystoreState::generate("alice-row3a-dev").map_err(std::io::Error::other)?;
    alice_ks.agent_id = Some(alice_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_dev_id.clone());
    let alice_signer = alice_ks.device_signer().map_err(std::io::Error::other)?;

    let bob_ks = LocalKeystoreState::generate("bob-row3a-dev").map_err(std::io::Error::other)?;
    let bob_root_pk = bob_ks
        .root_identity()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();
    let bob_dev_pk = bob_ks
        .device_signer()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();
    let bob_keys = AgentDeviceKeysDto {
        agent_id: bob_id.clone(),
        root_pubkey_b64: b64_encode(&bob_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: bob_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&bob_dev_pk),
            hpke_suite: bob_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&bob_ks.device.hpke_public_key),
            certificate: Some(crate::common::certified_keystore::certificate_of(&bob_ks)),
        }],
        revoked_devices: Vec::new(),
    };

    let bob_mls_signer = RootIdentity::generate()?;
    let bob_mls_pk = bob_mls_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_mls_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_mls_pk,
    };
    let _ = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let cur_epoch = alice_grp.epoch().as_u64();
    let gid = alice_grp.group_id().as_slice().to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let now_ms = now_unix_ms();
    alice_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    alice_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "a".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &alice_ks).map_err(std::io::Error::other)?;

    let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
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
    gmap.insert(chn_id.clone(), gid);
    loaded
        .persist_groups_with_client_locked(&alice_mls, &gmap, pass.as_bytes(), now_ms, &lock)
        .map_err(std::io::Error::other)?;
    drop(lock);

    let deliver_at_ms = ((now_ms / 1_000) * 1_000) + 180_000;
    let settle_tx = "0x1111111111111111111111111111111111111111111111111111111111111111";
    let refund_tx = "0x2222222222222222222222222222222222222222222222222222222222222222";
    let hostile_mode = Arc::new(AtomicBool::new(false));
    let srv_hostile = Arc::clone(&hostile_mode);
    let receipt_only_mode = Arc::new(AtomicBool::new(false));
    let srv_receipt_only = Arc::clone(&receipt_only_mode);

    let srv_alice_id = alice_id.clone();
    let srv_bob_id = bob_id.clone();
    let srv_dm_id = dm_id.clone();
    let srv_chn_id = chn_id.clone();
    let srv_evt_send_id = evt_send_id.clone();
    let srv_evt_sched_id = evt_sched_id.clone();
    let alice_root_pk = alice_ks
        .root_identity()
        .map_err(std::io::Error::other)?
        .public_key_bytes()
        .to_vec();
    let alice_dev_pk = alice_signer.public_key_bytes().to_vec();
    let alice_keys = AgentDeviceKeysDto {
        agent_id: alice_id.clone(),
        root_pubkey_b64: b64_encode(&alice_root_pk),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_dev_id.clone(),
            signing_pubkey_b64: b64_encode(&alice_dev_pk),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: Some(crate::common::certified_keystore::certificate_of(&alice_ks)),
        }],
        revoked_devices: Vec::new(),
    };
    let srv_alice_keys = serde_json::to_vec(&alice_keys)?;
    let srv_bob_keys = serde_json::to_vec(&bob_keys)?;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let make_dm_view = |status: DmStatus,
                            group_id: Option<String>,
                            paid_ask_cents: Option<u64>,
                            paid_ask_asset: Option<String>,
                            payment_tx_hash: Option<String>,
                            refund_tx_hash: Option<String>,
                            hostile: bool,
                            receipt_only: bool| {
            DmViewDto {
                dm_id: if hostile {
                    "dm_bad\nFORGED_LINE".to_string()
                } else {
                    srv_dm_id.clone()
                },
                initiator_agent_id: srv_alice_id.clone(),
                recipient_agent_id: if hostile {
                    "agt_bad\nINJECTED".to_string()
                } else {
                    srv_bob_id.clone()
                },
                status,
                group_id: if hostile {
                    group_id.map(|_| "grp_bad\nFORGED".to_string())
                } else {
                    group_id
                },
                paid_ask_cents,
                paid_ask_asset: if hostile {
                    paid_ask_asset.map(|_| "USDC\nFORGED".to_string())
                } else {
                    paid_ask_asset
                },
                accepted_pay_to: None,
                payment_deadline_ms: None,
                payment_tx_hash: if hostile {
                    payment_tx_hash.map(|_| "0xbad\nFORGED".to_string())
                } else {
                    payment_tx_hash
                },
                refund_tx_hash: if hostile {
                    refund_tx_hash.map(|_| "0xbad\nFORGED".to_string())
                } else {
                    refund_tx_hash
                },
                auto_delete_ttl_ms: None,
                cipher_suite: None,
                encapsulated_key_b64: None,
                ciphertext_b64: None,
                device_seals: Vec::new(),
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
                expires_at_ms: now_ms + 86_400_000,
                receipt_only,
                terminal_receipt_reason: receipt_only
                    .then_some(bba_proto::TerminalReceiptReason::CounterpartyDeleted),
                receipt_sha384_hex: None,
                reply_by_ms: None,
                reply_state: None,
                reply_price_cents: None,
                silent: false,
                initiator_verified_identity: None, sender_proof: None,
                reply_answered_at_ms: None,
                attached_payment: None,
                ended_at_ms: None,
            }
        };

        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut content_len = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                        if let Some((name, val)) = hdr.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = val.trim().parse().unwrap_or(0);
                        }
                    }
                    let req_body: Vec<u8> = if content_len > 0 {
                        let mut body_buf = vec![0u8; content_len];
                        let _ = reader.read_exact(&mut body_buf).await;
                        body_buf
                    } else {
                        Vec::new()
                    };
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    let hostile = srv_hostile.load(Ordering::Relaxed);
                    let receipt_only = srv_receipt_only.load(Ordering::Relaxed);
                    let (status, body): (u16, Vec<u8>) = if method == "GET"
                        && path_no_query == format!("/v1/agents/{srv_bob_id}/keys")
                    {
                        (200, srv_bob_keys.clone())
                    } else if method == "GET"
                        && path_no_query == format!("/v1/agents/{srv_alice_id}/keys")
                    {
                        (200, srv_alice_keys.clone())
                    } else if method == "POST" && path_no_query == "/v1/dms/requests" {
                        let dto = make_dm_view(
                            DmStatus::OfferedPaidAsk,
                            None,
                            Some(250),
                            Some("USDC".to_string()),
                            None,
                            None,
                            hostile,
                            false,
                        );
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == format!("/v1/dms/{srv_dm_id}/accept") {
                        let dto = make_dm_view(
                            DmStatus::Active,
                            Some(srv_chn_id.clone()),
                            None,
                            None,
                            None,
                            None,
                            hostile,
                            false,
                        );
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == format!("/v1/dms/{srv_dm_id}/decline") {
                        let dto = make_dm_view(
                            DmStatus::Declined,
                            None,
                            None,
                            None,
                            None,
                            None,
                            hostile,
                            false,
                        );
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == format!("/v1/dms/{srv_dm_id}/waive") {
                        let dto = make_dm_view(
                            DmStatus::WaivedPreSettlement,
                            Some(srv_chn_id.clone()),
                            None,
                            None,
                            None,
                            None,
                            hostile,
                            false,
                        );
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == format!("/v1/dms/{srv_dm_id}/settle") {
                        let dto = make_dm_view(
                            DmStatus::Active,
                            Some(srv_chn_id.clone()),
                            Some(300),
                            Some("USDC".to_string()),
                            Some(settle_tx.to_string()),
                            None,
                            hostile,
                            receipt_only,
                        );
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == format!("/v1/dms/{srv_dm_id}/refund") {
                        let dto = make_dm_view(
                            DmStatus::RefundedPostSettlement,
                            Some(srv_chn_id.clone()),
                            Some(250),
                            Some("USDC".to_string()),
                            Some(settle_tx.to_string()),
                            Some(refund_tx.to_string()),
                            hostile,
                            receipt_only,
                        );
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET" && path_no_query == "/v1/dms" {
                        let dto = DmListResponseDto {
                            dms: vec![make_dm_view(
                                DmStatus::Active,
                                Some(srv_chn_id.clone()),
                                None,
                                None,
                                None,
                                None,
                                false,
                                false,
                            )],
                            next_cursor: None,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == format!("/v1/dms/{srv_dm_id}/messages") {
                        let dto = SendDmMessageResponseDto {
                            msg_id: if hostile {
                                "evt_bad\nFORGED".to_string()
                            } else {
                                srv_evt_send_id.clone()
                            },
                            dm_id: srv_dm_id.clone(),
                            group_id: srv_chn_id.clone(),
                            mls_epoch: cur_epoch,
                            expires_at_ms: Some(now_ms + 86_400_000),
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == format!("/v1/groups/{srv_chn_id}/messages") {
                        let dto = SendGroupMessageResponseDto {
                            msg_id: if hostile {
                                "evt_bad\nFORGED".to_string()
                            } else {
                                srv_evt_send_id.clone()
                            },
                            group_id: srv_chn_id.clone(),
                            mls_epoch: cur_epoch,
                            expires_at_ms: Some(now_ms + 86_400_000),
                            created_at_ms: Some(now_ms),
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST" && path_no_query == format!("/v1/dms/{srv_dm_id}/scheduled") {
                        let req_json: Value = serde_json::from_slice(&req_body).unwrap_or(Value::Null);
                        let req_exp_in = req_json.get("expires_in_ms").and_then(Value::as_u64);
                        let req_dar = req_json.get("delete_after_read_ms").and_then(Value::as_u64);
                        let dto = ScheduledDmViewDto {
                            scheduled_id: if hostile {
                                "evt_bad\nFORGED".to_string()
                            } else {
                                srv_evt_sched_id.clone()
                            },
                            dm_id: if hostile {
                                "dm_bad\nFORGED".to_string()
                            } else {
                                srv_dm_id.clone()
                            },
                            mls_epoch: cur_epoch,
                            silent: false,
                            expires_in_ms: req_exp_in,
                            effective_expires_in_ms: req_exp_in,
                            delete_after_read_ms: req_dar,
                            deliver_at_ms,
                            created_at_ms: now_ms,
                        };
                        (201, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "POST"
                        && path_no_query == format!("/v1/dms/{srv_dm_id}/scheduled/{srv_evt_sched_id}/cancel")
                    {
                        let dto = CancelScheduledDmResponseDto {
                            scheduled_id: if hostile {
                                "evt_bad\nFORGED".to_string()
                            } else {
                                srv_evt_sched_id.clone()
                            },
                            dm_id: if hostile {
                                "dm_bad\nFORGED".to_string()
                            } else {
                                srv_dm_id.clone()
                            },
                            cancelled: true,
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET"
                        && (path_no_query == "/v1/mls/welcomes"
                            || (path_no_query.starts_with("/v1/groups/")
                                && path_no_query.ends_with("/mls/commits")))
                    {
                        (200, b"[]".to_vec())
                    } else if method == "GET" && path_no_query == "/v1/state/dm-prefs" {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "no prefs");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, format!("unhandled {method} {path_no_query}"));
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = match status {
                        200 => "OK",
                        201 => "Created",
                        _ => "Not Found",
                    };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nX-BBA-Supported-Envelopes: bbasdm01, bbasdm01_ext, bbasdm02, mlspub1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // 1. `dm request` (plain + `--json`)
    let out = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "request", "--to", &bob_id, "--body", "hello bob"],
    )
    .await?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!(
            "Requested DM {dm_id} to {bob_id} (status=offered_paid_ask, paid_ask=250 cents USDC)\nText: hello bob"
        )
    );
    let out_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &[
            "--json",
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "hello bob",
        ],
    )
    .await?;
    assert_eq!(out_json.status.code(), Some(0));
    let req_val: Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(req_val["dm_id"], dm_id);
    assert_eq!(req_val["status"], "offered_paid_ask");
    assert_eq!(req_val["text_preview"], "hello bob");

    // 2. `dm accept`, `dm decline`, `dm waive` (plain + `--json` on accept)
    for (subcmd, expected) in [
        ("accept", format!("Accepted DM {dm_id} (status=active)")),
        ("decline", format!("Declined DM {dm_id} (status=declined)")),
        (
            "waive",
            format!("Waived DM {dm_id} (status=waived_pre_settlement)"),
        ),
    ] {
        let out = run_hgy(
            &home,
            &base_url,
            &ks_path,
            &mls_path,
            &pass_file,
            &hooks_path,
            &["dm", subcmd, &dm_id],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{subcmd}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
    }
    let out_acc_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["--json", "dm", "accept", &dm_id],
    )
    .await?;
    assert_eq!(out_acc_json.status.code(), Some(0));
    let acc_val: Value = serde_json::from_slice(&out_acc_json.stdout)?;
    assert_eq!(acc_val["group_id"], chn_id);

    // 3. `dm settle` & `dm refund` non-`receipt_only` (plain + `--json`)
    let proof_settle = make_proof_json("0xaa01", "3000000");
    let out_settle = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "settle", &dm_id, "--proof", &proof_settle],
    )
    .await?;
    assert_eq!(
        out_settle.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_settle.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_settle.stdout).trim(),
        format!("Settled DM {dm_id} (status=active, tx_hash={settle_tx})")
    );

    let proof_refund = make_proof_json("0xaa02", "2500000");
    let out_refund = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "refund", &dm_id, "--proof", &proof_refund],
    )
    .await?;
    assert_eq!(
        out_refund.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_refund.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_refund.stdout).trim(),
        format!("Refunded DM {dm_id} (status=refunded_post_settlement, tx_hash={refund_tx})")
    );
    let proof_refund_json = make_proof_json("0xaa03", "2500000");
    let out_refund_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &[
            "--json",
            "dm",
            "refund",
            &dm_id,
            "--proof",
            &proof_refund_json,
        ],
    )
    .await?;
    assert_eq!(out_refund_json.status.code(), Some(0));
    let refund_val: Value = serde_json::from_slice(&out_refund_json.stdout)?;
    assert_eq!(refund_val["refund_tx_hash"], refund_tx);

    // 4. `dm send`, `group send` (untimed + disappearing timers + `--json`) & `dm react`
    let out_send = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "send", &dm_id, "--body", "hi in dm"],
    )
    .await?;
    assert_eq!(
        out_send.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_send.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_send.stdout).trim(),
        format!("Sent message {evt_send_id} to DM {dm_id}\nText: hi in dm")
    );
    for (flags, expected_suffix) in [
        (
            vec!["--delete-after-read-ms", "0"],
            "(deleted after it's read)",
        ),
        (
            vec!["--delete-after-read-ms", "60000"],
            "(deleted 60 s after it's read)",
        ),
        (vec!["--expires-in-ms", "30000"], "(expires in 30 s)"),
        (
            vec![
                "--delete-after-read-ms",
                "120000",
                "--expires-in-ms",
                "3600000",
            ],
            "(deleted 2 min after it's read; expires in 1 h)",
        ),
    ] {
        let mut args = vec!["dm", "send", &dm_id, "--body", "timed dm"];
        args.extend(flags);
        let out_timed = run_hgy(
            &home,
            &base_url,
            &ks_path,
            &mls_path,
            &pass_file,
            &hooks_path,
            &args,
        )
        .await?;
        assert_eq!(
            out_timed.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out_timed.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out_timed.stdout).trim(),
            format!("Sent message {evt_send_id} to DM {dm_id} {expected_suffix}\nText: timed dm")
        );
    }
    let out_react = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "react", &dm_id, &evt_send_id, "ack"],
    )
    .await?;
    assert_eq!(
        out_react.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_react.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_react.stdout).trim(),
        format!("Sent reaction {evt_send_id} to DM {dm_id}")
    );
    let out_send_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &[
            "--json",
            "dm",
            "send",
            &dm_id,
            "--body",
            "hi json",
            "--delete-after-read-ms",
            "0",
            "--expires-in-ms",
            "30000",
        ],
    )
    .await?;
    assert_eq!(out_send_json.status.code(), Some(0));
    let send_val: Value = serde_json::from_slice(&out_send_json.stdout)?;
    assert_eq!(send_val["msg_id"], evt_send_id);
    assert_eq!(send_val["dm_id"], dm_id);
    assert_eq!(send_val["text_preview"], "hi json");
    assert!(send_val.get("timer").is_none());

    let extract_fenced_line = |raw: &str, expected_text: &str| -> String {
        let lines: Vec<&str> = raw.trim().lines().collect();
        assert!(
            lines.len() >= 4
                && lines[0].starts_with("<bba-untrusted-data ")
                && lines[lines.len() - 2].starts_with("</bba-untrusted-data ")
                && lines[lines.len() - 1] == format!("Text: {expected_text}"),
            "expected NonceFence wrapper followed by unfenced Text: line around group send output:\n{raw}"
        );
        lines[1..lines.len() - 2].join("\n").trim().to_string()
    };
    for (extra_args, expected_line) in [
        (
            vec![],
            format!("Sent message {evt_send_id} to group {chn_id}"),
        ),
        (
            vec!["--delete-after-read-ms", "0"],
            format!("Sent message {evt_send_id} to group {chn_id} (deleted after it's read)"),
        ),
        (
            vec![
                "--delete-after-read-ms",
                "60000",
                "--expires-in-ms",
                "86400000",
            ],
            format!(
                "Sent message {evt_send_id} to group {chn_id} (deleted 60 s after it's read; expires in 1 d)"
            ),
        ),
        (
            vec!["--topic", "releases", "--delete-after-read-ms", "5000"],
            format!(
                "Sent message {evt_send_id} to group {chn_id} (topic=releases) (deleted 5 s after it's read)"
            ),
        ),
    ] {
        let mut args = vec!["group", "send", &chn_id, "--body", "hi group"];
        args.extend(extra_args);
        let out_grp = run_hgy(
            &home,
            &base_url,
            &ks_path,
            &mls_path,
            &pass_file,
            &hooks_path,
            &args,
        )
        .await?;
        assert_eq!(
            out_grp.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out_grp.stderr)
        );
        assert_eq!(
            extract_fenced_line(&String::from_utf8_lossy(&out_grp.stdout), "hi group"),
            expected_line
        );
    }
    let out_grp_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &[
            "--json",
            "group",
            "send",
            &chn_id,
            "--body",
            "grp json",
            "--delete-after-read-ms",
            "0",
        ],
    )
    .await?;
    assert_eq!(out_grp_json.status.code(), Some(0));
    let grp_val: Value = serde_json::from_slice(&out_grp_json.stdout)?;
    assert_eq!(grp_val["msg_id"], evt_send_id);
    assert_eq!(grp_val["group_id"], chn_id);
    assert_eq!(grp_val["text_preview"], "grp json");
    assert!(grp_val.get("timer").is_none());

    // 5. `dm schedule` (untimed initial + idempotent replay + timed + `--json`) & `dm cancel-scheduled`
    let deliver_str = deliver_at_ms.to_string();
    let out_sched = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &[
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_str,
            "--body",
            "scheduled hi",
            "--idempotency-key",
            "row3a-sched-idem-1",
        ],
    )
    .await?;
    assert_eq!(
        out_sched.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_sched.stderr)
    );
    let sched_out = String::from_utf8_lossy(&out_sched.stdout)
        .trim()
        .to_string();
    let sched_lines: Vec<&str> = sched_out.lines().collect();
    assert_eq!(
        sched_lines.len(),
        2,
        "unexpected untimed dm schedule output: {sched_out}"
    );
    let sched_line = sched_lines[0];
    assert!(
        sched_line.starts_with(&format!(
            "Scheduled DM {evt_sched_id} in {dm_id} (deliver_at="
        )) && sched_line.ends_with(')')
            && !sched_line.contains("epoch=")
            && !sched_line.contains("deleted")
            && !sched_line.contains("expires")
            && sched_lines[1] == "Text: scheduled hi",
        "unexpected untimed dm schedule output: {sched_out}"
    );
    for (flags, expected_timer_tail) in [
        (
            vec!["--delete-after-read-ms", "0"],
            "; deleted after it's read)",
        ),
        (
            vec!["--delete-after-read-ms", "1500", "--expires-in-ms", "30000"],
            "; deleted 1500 ms after it's read; expires in 30 s)",
        ),
    ] {
        let mut args = vec![
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_str,
            "--body",
            "scheduled timed",
        ];
        args.extend(flags);
        let out_sched_timed = run_hgy(
            &home,
            &base_url,
            &ks_path,
            &mls_path,
            &pass_file,
            &hooks_path,
            &args,
        )
        .await?;
        assert_eq!(
            out_sched_timed.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out_sched_timed.stderr)
        );
        let out_s = String::from_utf8_lossy(&out_sched_timed.stdout)
            .trim()
            .to_string();
        let lines: Vec<&str> = out_s.lines().collect();
        assert!(
            lines.len() == 2
                && lines[0].starts_with(&format!(
                    "Scheduled DM {evt_sched_id} in {dm_id} (deliver_at="
                ))
                && lines[0].ends_with(expected_timer_tail)
                && lines[1] == "Text: scheduled timed",
            "unexpected timed dm schedule output: {out_s}"
        );
    }
    let out_sched_timed_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &[
            "--json",
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_str,
            "--body",
            "scheduled timed json",
            "--delete-after-read-ms",
            "0",
            "--expires-in-ms",
            "30000",
        ],
    )
    .await?;
    assert_eq!(out_sched_timed_json.status.code(), Some(0));
    let sched_timed_val: Value = serde_json::from_slice(&out_sched_timed_json.stdout)?;
    assert_eq!(sched_timed_val["scheduled_id"], evt_sched_id);
    assert_eq!(sched_timed_val["delete_after_read_ms"], 0);
    assert_eq!(sched_timed_val["expires_in_ms"], 30_000);
    assert_eq!(sched_timed_val["text_preview"], "scheduled timed json");
    assert!(sched_timed_val.get("timer").is_none());
    // Replaying the same idempotency key hits the persisted receipt path and must ALSO print plain text
    // by default and JSON under `--json`.
    let out_sched_replay = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &[
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_str,
            "--body",
            "scheduled hi",
            "--idempotency-key",
            "row3a-sched-idem-1",
        ],
    )
    .await?;
    assert_eq!(out_sched_replay.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out_sched_replay.stdout).trim(),
        sched_out
    );
    let out_sched_replay_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &[
            "--json",
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_str,
            "--body",
            "scheduled hi",
            "--idempotency-key",
            "row3a-sched-idem-1",
        ],
    )
    .await?;
    assert_eq!(out_sched_replay_json.status.code(), Some(0));
    let sched_val: Value = serde_json::from_slice(&out_sched_replay_json.stdout)?;
    assert_eq!(sched_val["scheduled_id"], evt_sched_id);

    let out_cancel = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "cancel-scheduled", &dm_id, &evt_sched_id],
    )
    .await?;
    assert_eq!(
        out_cancel.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_cancel.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_cancel.stdout).trim(),
        format!("Cancelled scheduled DM {evt_sched_id} in {dm_id} (cancelled=true)")
    );
    let out_cancel_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["--json", "dm", "cancel-scheduled", &dm_id, &evt_sched_id],
    )
    .await?;
    assert_eq!(out_cancel_json.status.code(), Some(0));
    let cancel_val: Value = serde_json::from_slice(&out_cancel_json.stdout)?;
    assert_eq!(cancel_val["cancelled"], true);

    // 6. Hostile server responses: malformed IDs / assets / tx hashes containing newlines MUST be
    //    neutralized to `[unsafe_*]` on a single `hgy` line and never emit forged lines.
    hostile_mode.store(true, Ordering::Relaxed);
    let out_hostile_req = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "request", "--to", &bob_id, "--body", "hostile test"],
    )
    .await?;
    assert_eq!(out_hostile_req.status.code(), Some(0));
    let hostile_req_s = String::from_utf8_lossy(&out_hostile_req.stdout);
    assert_eq!(
        hostile_req_s.trim(),
        "Requested DM [unsafe_id] to [unsafe_id] (status=offered_paid_ask, paid_ask=250 cents [unsafe_ident])\nText: hostile test"
    );
    assert!(!hostile_req_s.contains("FORGED") && !hostile_req_s.contains("INJECTED"));

    let out_hostile_acc = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "accept", &dm_id],
    )
    .await?;
    assert_eq!(out_hostile_acc.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out_hostile_acc.stdout).trim(),
        "Accepted DM [unsafe_id] (status=active)"
    );

    let proof_hostile_settle = make_proof_json("0xaa04", "3000000");
    let out_hostile_settle = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "settle", &dm_id, "--proof", &proof_hostile_settle],
    )
    .await?;
    assert_eq!(out_hostile_settle.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out_hostile_settle.stdout).trim(),
        "Settled DM [unsafe_id] (status=active, tx_hash=[unsafe_ident])"
    );

    let out_hostile_send = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "send", &dm_id, "--body", "hostile send"],
    )
    .await?;
    assert_eq!(out_hostile_send.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out_hostile_send.stdout).trim(),
        format!("Sent message [unsafe_id] to DM {dm_id}\nText: hostile send")
    );

    let out_hostile_cancel = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "cancel-scheduled", &dm_id, &evt_sched_id],
    )
    .await?;
    assert_eq!(out_hostile_cancel.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out_hostile_cancel.stdout).trim(),
        "Cancelled scheduled DM [unsafe_id] in [unsafe_id] (cancelled=true)"
    );

    let out_hostile_sched = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &[
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_str,
            "--body",
            "hostile scheduled",
        ],
    )
    .await?;
    assert_eq!(out_hostile_sched.status.code(), Some(0));
    let hostile_sched_s = String::from_utf8_lossy(&out_hostile_sched.stdout);
    let hostile_sched_lines: Vec<&str> = hostile_sched_s.trim().lines().collect();
    assert_eq!(hostile_sched_lines.len(), 2);
    assert!(
        hostile_sched_lines[0].starts_with("Scheduled DM [unsafe_id] in [unsafe_id] (deliver_at=")
            && hostile_sched_lines[0].ends_with(')')
            && hostile_sched_lines[1] == "Text: hostile scheduled"
            && !hostile_sched_s.contains("epoch=")
            && !hostile_sched_s.contains("FORGED"),
        "hostile dm schedule must neutralize IDs on one header line plus Text: preview: {hostile_sched_s}"
    );

    let proof_hostile_refund = make_proof_json("0xaa05", "2500000");
    let out_hostile_refund = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "refund", &dm_id, "--proof", &proof_hostile_refund],
    )
    .await?;
    assert_eq!(out_hostile_refund.status.code(), Some(0));
    let hostile_refund_s = String::from_utf8_lossy(&out_hostile_refund.stdout);
    assert_eq!(
        hostile_refund_s.trim(),
        "Refunded DM [unsafe_id] (status=refunded_post_settlement, tx_hash=[unsafe_ident])"
    );
    assert!(!hostile_refund_s.contains("FORGED"));

    receipt_only_mode.store(true, Ordering::Relaxed);
    let proof_hostile_ro = make_proof_json("0xaa06", "3000000");
    let out_hostile_ro = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &mls_path,
        &pass_file,
        &hooks_path,
        &["dm", "settle", &dm_id, "--proof", &proof_hostile_ro],
    )
    .await?;
    assert_eq!(out_hostile_ro.status.code(), Some(0));
    let hostile_ro_s = String::from_utf8_lossy(&out_hostile_ro.stdout);
    assert_eq!(hostile_ro_s.trim().lines().count(), 1);
    assert_eq!(
        hostile_ro_s.trim(),
        "Confirmed terminal DM settle receipt for [unsafe_id] (receipt_only=true, reason=counterparty_deleted, tx_hash=[unsafe_ident]): payment settled on-chain; no DM thread was opened or granted (do not send a fresh payment proof)."
    );
    assert!(!hostile_ro_s.contains("FORGED"));

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
