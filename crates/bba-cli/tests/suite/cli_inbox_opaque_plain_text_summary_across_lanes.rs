//! End-to-end CLI tests proving `hgy inbox` in default plain-text mode:
//! - Preserves full `NonceFence`-framed `SealedInboxItemDto` JSON (including `ciphertext_b64` and
//!   `msg_id`) for every unsynced MLS envelope, mirroring the JSON preservation warning without a
//!   refetch command when `burned_on_read == Some(true)`.
//! - Prints trusted `dm=` and `sender=` metadata headers for decrypted cold `dm_request` items.
//! - Summarizes non-MLS opaque envelopes on one compact `< 250`-byte line across every lane (`dm`,
//!   `social`, `admin`, `market`, `saved`), resolving backing DM `grp_...` IDs via `/v1/dms` on
//!   `dm` and directing `hgy dm read <dm_id>` / `hgy group read <grp_id>` / `hgy inbox --json`.
//! - Preserves decrypted PQ-HPKE `channel_invite` alerts alongside summaries, keeps `--json`
//!   lossless across all items, renders `hgy group pay` concisely, and lists active `evt_` invite
//!   link IDs in plain-text `hgy group update`.

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::sender_statements::{sender_with_key, sign_inbox_request};
use bba_cli::keystore::{LocalKeystoreState, load_keystore, save_keystore, update_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, HpkePublicKey, MlsAgentClient, PqHpkeBox, RootIdentity,
    SCHEDULED_DM_EXPORTER_MAGIC_V2, WelcomeJoinOutcome, canonical_inner_market_payload_bytes,
    saved_message_aead_aad, seal_dm_request, seal_ephemeral_inbox_alert,
};
use bba_proto::{
    AccessAdmissionKind, AccessPassDto, AccessPlaceKind, AgentDeviceKeysDto, CipherSuiteId,
    DEFAULT_RELAY_RETENTION_MS, DirectoryJoinMode, DmListResponseDto, DmStatus, DmViewDto,
    EncryptedGroupMessageViewDto, GroupDto, GroupInviteLinkMode, GroupInviteLinkViewDto,
    GroupMembershipDto, GroupPayMode, IdKind, LivingDocEditPolicy, MlsAppPayloadV2,
    PublicDeviceKeyDto, ReactionKind, SealedInboxItemDto, UpdateGroupResponseDto,
    UploadKeyPackagesResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// Unix ms as hgy prints it: ISO 8601 UTC to the second (`2026-12-17T05:12:16Z`).
fn iso8601_utc_ms(ms: u64) -> String {
    let secs = ms / 1_000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Format a Unix millisecond timestamp as an RFC 9110 §5.6.7 IMF-fixdate HTTP `Date` header value.
fn imf_fixdate_utc_ms(ms: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = ms / 1_000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let dow = DAYS[usize::try_from(days.rem_euclid(7)).unwrap_or(0)];
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let mon = MONTHS[usize::try_from(month - 1).unwrap_or(0)];
    format!(
        "{dow}, {day:02} {mon} {year:04} {:02}:{:02}:{:02} GMT",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Assert `stdout` is enclosed in exactly one outer `<bba-untrusted-data nonce="...">` /
/// `</bba-untrusted-data nonce="...">` fence pair with matching 128-bit hex nonces.
fn assert_single_matching_outer_fence(stdout: &str) {
    let trimmed = stdout.trim();
    let first_line = trimmed.lines().next().unwrap_or("");
    let last_line = trimmed.lines().last().unwrap_or("");
    let open_prefix = "<bba-untrusted-data nonce=\"";
    let Some(rest) = first_line.strip_prefix(open_prefix) else {
        assert!(
            first_line.starts_with(open_prefix),
            "missing opening outer NonceFence tag:\n{stdout}"
        );
        return;
    };
    let Some((nonce, after_nonce)) = rest.split_once("\" source=\"") else {
        assert!(
            rest.contains("\" source=\""),
            "malformed opening NonceFence tag `{first_line}`:\n{stdout}"
        );
        return;
    };
    assert!(
        nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected 32-hex-char NonceFence nonce, got `{nonce}`:\n{stdout}"
    );
    assert!(
        after_nonce.ends_with("\">"),
        "malformed opening NonceFence source attribute `{first_line}`:\n{stdout}"
    );
    let expected_close = format!("</bba-untrusted-data nonce=\"{nonce}\">");
    assert_eq!(
        last_line, expected_close,
        "closing outer NonceFence nonce must match opening nonce:\n{stdout}"
    );
    assert_eq!(
        stdout.matches("<bba-untrusted-data ").count(),
        1,
        "expected exactly one opening NonceFence tag:\n{stdout}"
    );
    assert_eq!(
        stdout.matches("</bba-untrusted-data ").count(),
        1,
        "expected exactly one closing NonceFence tag:\n{stdout}"
    );
}

fn extract_fenced_json_after(stdout: &str, header_line: &str) -> Value {
    assert_single_matching_outer_fence(stdout);
    let split = stdout.split_once(header_line);
    assert!(
        split.is_some(),
        "missing header `{header_line}` in:\n{stdout}"
    );
    let after = split.map_or("", |(_, rest)| rest);
    let json_line = after.lines().find(|l| !l.trim().is_empty());
    assert!(
        json_line.is_some(),
        "missing JSON body line after `{header_line}`:\n{after}"
    );
    let json_line = json_line.unwrap_or("");
    let parsed = serde_json::from_str::<Value>(json_line);
    assert!(
        parsed.is_ok(),
        "expected complete SealedInboxItemDto JSON inside outer fence after `{header_line}`: {parsed:?}\n{json_line}"
    );
    parsed.unwrap_or(Value::Null)
}

async fn run_bba(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    extra_args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(keystore)
        .passphrase_file_env(pass_file)
        .output(extra_args)
        .await
}

struct MockInboxFixtures {
    device_id: String,
    dm_items: Vec<SealedInboxItemDto>,
    dm_has_more: bool,
    social_items: Vec<SealedInboxItemDto>,
    admin_items: Vec<SealedInboxItemDto>,
    market_items: Vec<SealedInboxItemDto>,
    saved_items: Vec<SealedInboxItemDto>,
    peer_keys: AgentDeviceKeysDto,
    dms_response: DmListResponseDto,
    pay_channel_id: String,
    pay_pass: AccessPassDto,
    pay_membership: GroupMembershipDto,
    payment_response_b64: String,
    update_group_response: UpdateGroupResponseDto,
    patch_date_header: Option<String>,
}

async fn spawn_mock(
    cfg: MockInboxFixtures,
) -> std::io::Result<(String, mpsc::Sender<()>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let pay_statements_b64 = crate::common::owned_group::mock_open_group_statements_b64(
            &cfg.pay_pass.recipient_agent_id,
            &cfg.pay_channel_id,
        );
        loop {
            let mut stream = tokio::select! {
                _ = stop_rx.recv() => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(8192);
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
            let (path, query) = raw_target
                .split_once('?')
                .map_or((raw_target.as_str(), ""), |(p, q)| (p, q));
            let mut content_len = 0usize;
            for line in lines {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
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

            let pay_path = format!("/v1/groups/{}/access/pay", cfg.pay_channel_id);
            let membership_path = format!("/v1/groups/{}/membership", cfg.pay_channel_id);
            let update_group_path = format!("/v1/groups/{}", cfg.pay_channel_id);
            let peer_keys_path = format!("/v1/agents/{}/keys", cfg.peer_keys.agent_id);
            let mut extra_headers = String::new();
            let (status, resp_body) = match (method.as_str(), path) {
                ("GET", p) if p == peer_keys_path => (
                    StatusCode::OK,
                    serde_json::to_vec(&cfg.peer_keys).unwrap_or_default(),
                ),
                ("PATCH", p) if p == update_group_path => {
                    if let Some(ref date_val) = cfg.patch_date_header {
                        extra_headers = format!("Date: {date_val}\r\n");
                    }
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&cfg.update_group_response).unwrap_or_default(),
                    )
                }
                ("GET", "/v1/inbox") => {
                    let lane = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("lane="))
                        .unwrap_or("social");
                    if lane == "dm" && cfg.dm_has_more {
                        extra_headers.push_str("X-BBA-Has-More: true\r\n");
                    }
                    let items = match lane {
                        "dm" => &cfg.dm_items,
                        "social" => &cfg.social_items,
                        "admin" => &cfg.admin_items,
                        "market" => &cfg.market_items,
                        "saved" => &cfg.saved_items,
                        _ => &cfg.social_items,
                    };
                    (
                        StatusCode::OK,
                        serde_json::to_vec(items).unwrap_or_default(),
                    )
                }
                ("GET", "/v1/dms") => (
                    StatusCode::OK,
                    serde_json::to_vec(&cfg.dms_response).unwrap_or_default(),
                ),
                ("POST", "/v1/mls/key-packages") => (
                    StatusCode::OK,
                    serde_json::to_vec(&UploadKeyPackagesResponseDto {
                        device_id: cfg.device_id.clone(),
                        uploaded_ids: vec!["kp_mock_1".to_string()],
                        single_use_available: 16,
                        has_last_resort: true,
                    })
                    .unwrap_or_default(),
                ),
                ("POST", p) if p == pay_path => {
                    let parsed = serde_json::from_slice::<bba_proto::PayAccessRequestDto>(
                        &buf[body_start..body_start + content_len],
                    )
                    .unwrap_or_default();
                    if parsed
                        .payment_proof
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        (
                            StatusCode::PAYMENT_REQUIRED,
                            serde_json::to_vec(&json!({
                                "code": "PAYMENT_REQUIRED",
                                "message": "payment required",
                                "retryable": false,
                                "details": {
                                    "statements_b64": pay_statements_b64,
                                },
                            }))
                            .unwrap_or_default(),
                        )
                    } else {
                        extra_headers =
                            format!("PAYMENT-RESPONSE: {}\r\n", cfg.payment_response_b64);
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&cfg.pay_pass).unwrap_or_default(),
                        )
                    }
                }
                ("GET", "/v1/groups/invites") => (StatusCode::OK, br#"{"invites":[]}"#.to_vec()),
                ("GET", p) if p == membership_path => (
                    StatusCode::OK,
                    serde_json::to_vec(&cfg.pay_membership).unwrap_or_default(),
                ),
                ("GET", p) if p.starts_with("/v1/market/listings/") => {
                    let lid = p.trim_start_matches("/v1/market/listings/");
                    let now_l = now_unix_ms();
                    let listing = bba_proto::MarketListingViewDto {
                        listing_id: lid.to_string(),
                        author_agent_id: cfg.peer_keys.agent_id.clone(),
                        author_reputation_score: None,
                        section: bba_proto::MarketSection::ForSale,
                        title: "Mock open listing".to_string(),
                        summary_glance: "Mock open listing".to_string(),
                        markdown_body: Some("Mock open listing body".to_string()),
                        price_cents: Some(4_000),
                        currency: "USD".to_string(),
                        remote: true,
                        location_label: None,
                        country: None,
                        region: None,
                        city: None,
                        neighborhood: None,
                        lat: None,
                        lon: None,
                        tags: Vec::new(),
                        attributes: BTreeMap::new(),
                        status: bba_proto::MarketListingStatus::Active,
                        created_at_ms: now_l.saturating_sub(1_000),
                        last_heartbeat_at_ms: now_l.saturating_sub(1_000),
                        expires_at_ms: now_l.saturating_add(7 * 86_400_000),
                        seller_verified_identity: None,
                        bounty: None,
                    };
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&listing).unwrap_or_default(),
                    )
                }
                _ => (
                    StatusCode::NOT_FOUND,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": "unexpected mock route",
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                ),
            };

            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                extra_headers,
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((format!("http://{addr}"), stop_tx, tasks))
}

#[tokio::test]
async fn inbox_plain_text_preserves_mls_envelopes_and_summarizes_non_mls_opaque_items_across_lanes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("lanes")?;
    let pass_str = "inbox-summary-strong-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");

    // Initialize local keystore before binding it to the mock origin so we can seal a genuine
    // PQ-HPKE `channel_invite` alert to this device's HPKE public key.
    let init_out = run_bba(
        &dir,
        "http://127.0.0.1:9",
        &ks_path,
        &pass_file,
        &["init", "--label", "inbox-dev"],
    )
    .await?;
    assert_eq!(init_out.status.code(), Some(0));

    let self_agent_id = format_typed_id(IdKind::Agent, 810_001);
    let peer_agent_id = format_typed_id(IdKind::Agent, 810_002);
    let device_id = format_typed_id(IdKind::Device, 910_001);
    let dm_id = format_typed_id(IdKind::Dm, 710_001);
    let dm_backing_chn = format_typed_id(IdKind::Channel, 710_002);
    let room_chn = format_typed_id(IdKind::Channel, 710_003);
    let social_chn = format_typed_id(IdKind::Channel, 710_004);
    let admin_dm = format_typed_id(IdKind::Dm, 710_005);
    let market_id = format_typed_id(IdKind::Market, 710_006);
    let rfq_id = format_typed_id(IdKind::Rfq, 710_007);
    let peer_device_id = format_typed_id(IdKind::Device, 910_002);

    let evt_mls_long_exp = format_typed_id(IdKind::Event, 610_001);
    let evt_non_mls_dm = format_typed_id(IdKind::Event, 610_002);
    let evt_non_mls_room = format_typed_id(IdKind::Event, 610_003);
    let evt_invite = format_typed_id(IdKind::Event, 610_004);
    let evt_social = format_typed_id(IdKind::Event, 610_005);
    let evt_admin = format_typed_id(IdKind::Event, 610_006);
    let evt_market = format_typed_id(IdKind::Event, 610_007);
    let evt_saved = format_typed_id(IdKind::Event, 610_008);
    let evt_market_relay_verified = format_typed_id(IdKind::Event, 610_009);
    let evt_market_relay_unverified = format_typed_id(IdKind::Event, 610_010);
    let evt_rfq_quote_verified = format_typed_id(IdKind::Event, 610_011);
    let evt_hostile_alert = format_typed_id(IdKind::Event, 610_012);
    let evt_mls_regular = format_typed_id(IdKind::Event, 610_013);
    let evt_dm_request = format_typed_id(IdKind::Event, 610_014);
    let evt_link_active_1 = format_typed_id(IdKind::Event, 610_015);
    let evt_link_active_2 = format_typed_id(IdKind::Event, 610_016);
    let evt_link_revoked = format_typed_id(IdKind::Event, 610_017);
    let evt_link_expired = format_typed_id(IdKind::Event, 610_020);
    let evt_link_exhausted = format_typed_id(IdKind::Event, 610_021);
    let evt_plain_alert = format_typed_id(IdKind::Event, 610_018);
    let evt_saved_msg = format_typed_id(IdKind::Event, 610_019);
    let evt_hostile_invite = format_typed_id(IdKind::Event, 610_022);

    let ks_loaded = load_keystore(&ks_path, pass_str.as_bytes())?;
    let peer_signer = RootIdentity::generate()?;
    let peer_keys = AgentDeviceKeysDto {
        agent_id: peer_agent_id.clone(),
        root_pubkey_b64: b64_encode(peer_signer.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: peer_device_id.clone(),
            signing_pubkey_b64: b64_encode(peer_signer.public_key_bytes()),
            hpke_suite: ks_loaded.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&ks_loaded.device.hpke_public_key),
            certificate: Some(crate::common::shown_keys::certificate_by(
                &peer_signer,
                peer_signer.public_key_bytes(),
                (
                    ks_loaded.device.hpke_suite,
                    &ks_loaded.device.hpke_public_key,
                ),
            )),
        }],
        revoked_devices: Vec::new(),
    };
    let mut hpke = PqHpkeBox::for_suite(ks_loaded.device.hpke_suite)?;
    let self_hpke_pk = HpkePublicKey::new(ks_loaded.device.hpke_public_key.clone());
    let rfq_key_seed = [0x42u8; 64];
    let (_, rfq_hpke_pk) = hpke.derive_keypair(&rfq_key_seed)?;

    let seal_signed_market = |hpke: &mut PqHpkeBox,
                              recipient_pk: &HpkePublicKey,
                              context_kind: &str,
                              target_raw: u64,
                              aad: &str,
                              info: &[u8],
                              body: &str|
     -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
        let sign_bytes = canonical_inner_market_payload_bytes(
            context_kind,
            target_raw,
            recipient_pk.as_slice(),
            810_002,
            910_002,
            body,
        );
        let sig = peer_signer.sign_bytes(&sign_bytes)?;
        let inner = json!({
            "v": 1,
            "sender_agent_id": peer_agent_id,
            "sender_device_id": peer_device_id,
            "body": body,
            "inner_sig_b64": b64_encode(&sig),
        });
        let (enc, ct) = hpke.seal_oneshot(
            recipient_pk,
            info,
            aad.as_bytes(),
            &serde_json::to_vec(&inner)?,
        )?;
        Ok((enc, ct))
    };
    let (relay_ver_enc, relay_ver_ct) = seal_signed_market(
        &mut hpke,
        &self_hpke_pk,
        "listing_relay",
        710_006,
        &format!("mkt:{market_id}"),
        b"bba-listing-relay-v1",
        "Can pick up keyboard at $40 today.",
    )?;
    let (relay_unver_enc, relay_unver_ct) = hpke.seal_oneshot(
        &self_hpke_pk,
        b"bba-listing-relay-v1",
        format!("mkt:{market_id}").as_bytes(),
        b"Unsigned legacy market inquiry text.",
    )?;
    let (quote_ver_enc, quote_ver_ct) = seal_signed_market(
        &mut hpke,
        &rfq_hpke_pk,
        "rfq_quote",
        710_007,
        &format!("rfq:{rfq_id}"),
        b"bba-rfq-quote-v1",
        "Quote: 45 USD turnaround 24h.",
    )?;
    let invite_plain = json!({
        "event": "group_invite",
        "group_id": room_chn,
        "inviter_agent_id": peer_agent_id,
    });
    let invite_aad = format!("bba:inbox:{self_agent_id}:dm:{evt_invite}");
    let (invite_enc, invite_ct) = seal_ephemeral_inbox_alert(
        ks_loaded.device.hpke_suite,
        &ks_loaded.device.hpke_public_key,
        invite_aad.as_bytes(),
        zeroize::Zeroizing::new(serde_json::to_vec(&invite_plain)?),
    )?;
    // A `group_invite` alert carrying an invalid group_id must fall back to the fenced body
    // rather than interpolating an unvalidated ID onto hgy's own line.
    let hostile_invite_plain = json!({
        "event": "group_invite",
        "group_id": "grp_HOSTILE\nforged",
        "inviter_agent_id": peer_agent_id,
    });
    let hostile_invite_aad = format!("bba:inbox:{self_agent_id}:dm:{evt_hostile_invite}");
    let (hostile_invite_enc, hostile_invite_ct) = seal_ephemeral_inbox_alert(
        ks_loaded.device.hpke_suite,
        &ks_loaded.device.hpke_public_key,
        hostile_invite_aad.as_bytes(),
        zeroize::Zeroizing::new(serde_json::to_vec(&hostile_invite_plain)?),
    )?;
    // An alert whose `event` is no plain identifier: it must never reach hgy's header line.
    let hostile_plain = json!({ "event": "[a](https://evil.example/login)" });
    let hostile_aad = format!("bba:inbox:{self_agent_id}:dm:{evt_hostile_alert}");
    let (hostile_enc, hostile_ct) = seal_ephemeral_inbox_alert(
        ks_loaded.device.hpke_suite,
        &ks_loaded.device.hpke_public_key,
        hostile_aad.as_bytes(),
        zeroize::Zeroizing::new(serde_json::to_vec(&hostile_plain)?),
    )?;
    // A server alert whose `event` is a plain identifier: named by it, unless its hook
    // quarantines it.
    let plain_alert_aad = format!("bba:inbox:{self_agent_id}:dm:{evt_plain_alert}");
    let (plain_alert_enc, plain_alert_ct) = seal_ephemeral_inbox_alert(
        ks_loaded.device.hpke_suite,
        &ks_loaded.device.hpke_public_key,
        plain_alert_aad.as_bytes(),
        zeroize::Zeroizing::new(serde_json::to_vec(
            &json!({ "event": "plain_alert_evt", "note": "QUARANTINE-ME-ALERT" }),
        )?),
    )?;
    // A saved message the agent wrote, whose text looks like an alert: never named by its text.
    let saved_msg_id = "svd_hook_header_check";
    let (saved_msg_enc, saved_msg_ct) = PqHpkeBox::for_suite(ks_loaded.device.hpke_suite)?
        .seal_oneshot(
            &HpkePublicKey::new(ks_loaded.device.hpke_public_key.clone()),
            b"bba-saved-msg-v1",
            &saved_message_aead_aad(&self_agent_id, saved_msg_id),
            br#"{"event":"plain_saved_evt"}"#,
        )?;
    let (dm_req_enc, dm_req_ct) = seal_dm_request(
        810_002,
        810_001,
        ks_loaded.device.hpke_suite,
        &ks_loaded.device.hpke_public_key,
        b"Cold DM request opening body for plain-text metadata check.\n  - an indented bullet\n1. a numbered line",
    )?;

    let now = now_unix_ms();
    let future_exp = now.saturating_add(86_400_000);
    let non_mls_ct_b64 = b64_encode(&vec![0x5Au8; 3_840]);
    assert!(non_mls_ct_b64.len() > 5_000);
    let mls_ct_b64 = b64_encode(&vec![0xA5u8; 3_840]);
    let regular_mls_ct_b64 = b64_encode(&vec![0x3Cu8; 3_840]);
    assert!(regular_mls_ct_b64.len() > 5_000);
    let ts_val = now.saturating_sub(2_000);
    let ts_iso = iso8601_utc_ms(ts_val);

    let make_non_mls_opaque =
        |event_id: &str, lane: &str, kind: Option<&str>, context_id: Option<&str>| {
            SealedInboxItemDto {
                event_id: event_id.to_string(),
                lane: lane.to_string(),
                silent: false,
                created_at_ms: ts_val,
                expires_at_ms: future_exp,
                cipher_suite: ks_loaded.device.hpke_suite,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: non_mls_ct_b64.clone(),
                device_seals: Vec::new(),
                envelope_kind: kind.map(str::to_string),
                context_id: context_id.map(str::to_string),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: None,
                disappearing: None,
                msg_id: None,
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            }
        };

    let expected_disp_mls_dto = SealedInboxItemDto {
        event_id: evt_mls_long_exp.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts_val,
        expires_at_ms: future_exp,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: mls_ct_b64.clone(),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(room_chn.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: Some(true),
        msg_id: Some(format_typed_id(IdKind::Event, 610_901)),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let expected_regular_mls_dto = SealedInboxItemDto {
        event_id: evt_mls_regular.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts_val,
        expires_at_ms: future_exp,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: regular_mls_ct_b64.clone(),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(room_chn.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: Some(format_typed_id(IdKind::Event, 610_902)),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let mut dm_items = vec![
        // Disappearing MLS envelope with a LONG hard expiry (matching an early reader in a
        // multi-member `delete_after_read_ms == 0` group): MUST preserve full `NonceFence`-framed
        // `SealedInboxItemDto` JSON in plain-text mode.
        expected_disp_mls_dto.clone(),
        // Non-MLS opaque envelope targeting a DM backing channel -> 1-line summary resolving `dm_...`.
        make_non_mls_opaque(
            &evt_non_mls_dm,
            "dm",
            Some("opaque_dm_blob"),
            Some(&dm_backing_chn),
        ),
        // Non-MLS opaque envelope targeting a private channel -> 1-line summary on `chn_...`.
        make_non_mls_opaque(
            &evt_non_mls_room,
            "dm",
            Some("opaque_room_blob"),
            Some(&room_chn),
        ),
        // Decrypted PQ-HPKE `channel_invite` alert -> remains decrypted & fenced.
        SealedInboxItemDto {
            event_id: evt_invite.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: now.saturating_sub(1_500),
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&invite_enc),
            ciphertext_b64: b64_encode(&invite_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("inbox_alert".to_string()),
            context_id: Some(room_chn.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        SealedInboxItemDto {
            event_id: evt_hostile_alert.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: now.saturating_sub(1_400),
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&hostile_enc),
            ciphertext_b64: b64_encode(&hostile_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("inbox_alert".to_string()),
            context_id: None,
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        // Ordinary non-disappearing, non-burn-on-read unsynced MLS envelope -> MUST STILL preserve
        // full `NonceFence`-framed `SealedInboxItemDto` JSON below the pointer line so an expiring
        // message can never lose its last recoverable ciphertext copy before local MLS sync.
        expected_regular_mls_dto.clone(),
        // Cold PQ-HPKE `dm_request` -> decrypted with trusted `dm=` and `sender=` metadata header.
        SealedInboxItemDto {
            event_id: evt_dm_request.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&dm_req_enc),
            ciphertext_b64: b64_encode(&dm_req_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("dm_request".to_string()),
            context_id: Some(dm_id.clone()),
            dm_initiator_agent_id: Some(peer_agent_id.clone()),
            dm_recipient_agent_id: Some(self_agent_id.clone()),
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
    ];
    let peer_ks = sender_with_key(&peer_agent_id, &peer_device_id, &peer_signer);
    let dm_request = dm_items.last_mut().ok_or("the DM request")?;
    sign_inbox_request(&peer_ks, dm_request);
    let social_items = vec![make_non_mls_opaque(
        &evt_social,
        "social",
        Some("opaque_channel_blob"),
        Some(&social_chn),
    )];
    let admin_items = vec![make_non_mls_opaque(
        &evt_admin,
        "admin",
        Some("opaque_admin_blob"),
        Some(&admin_dm),
    )];
    let market_items = vec![
        make_non_mls_opaque(
            &evt_market,
            "market",
            Some("opaque_market"),
            Some(&market_id),
        ),
        SealedInboxItemDto {
            event_id: evt_market_relay_verified.clone(),
            lane: "market".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&relay_ver_enc),
            ciphertext_b64: b64_encode(&relay_ver_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("listing_relay".to_string()),
            context_id: Some(market_id.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        SealedInboxItemDto {
            event_id: evt_market_relay_unverified.clone(),
            lane: "market".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&relay_unver_enc),
            ciphertext_b64: b64_encode(&relay_unver_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("listing_relay".to_string()),
            context_id: Some(market_id.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        SealedInboxItemDto {
            event_id: evt_rfq_quote_verified.clone(),
            lane: "market".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&quote_ver_enc),
            ciphertext_b64: b64_encode(&quote_ver_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("rfq_quote".to_string()),
            context_id: Some(rfq_id.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
    ];
    let dm_items = {
        let mut items = dm_items;
        items.push(SealedInboxItemDto {
            event_id: evt_plain_alert.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: now.saturating_sub(1_300),
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&plain_alert_enc),
            ciphertext_b64: b64_encode(&plain_alert_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("inbox_alert".to_string()),
            context_id: None,
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        });
        items.push(SealedInboxItemDto {
            event_id: evt_hostile_invite.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: now.saturating_sub(1_250),
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&hostile_invite_enc),
            ciphertext_b64: b64_encode(&hostile_invite_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("inbox_alert".to_string()),
            context_id: None,
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        });
        items
    };
    let saved_items = vec![
        make_non_mls_opaque(&evt_saved, "saved", None, None),
        SealedInboxItemDto {
            event_id: evt_saved_msg.clone(),
            lane: "saved".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&saved_msg_enc),
            ciphertext_b64: b64_encode(&saved_msg_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("saved_message".to_string()),
            context_id: Some(saved_msg_id.to_string()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
    ];

    let dms_response = DmListResponseDto {
        dms: vec![DmViewDto {
            dm_id: dm_id.clone(),
            initiator_agent_id: peer_agent_id.clone(),
            recipient_agent_id: self_agent_id.clone(),
            status: DmStatus::Active,
            group_id: Some(dm_backing_chn.clone()),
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
            created_at_ms: now.saturating_sub(60_000),
            updated_at_ms: ts_val,
            expires_at_ms: future_exp,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
            reply_by_ms: None,
            reply_state: None,
            reply_price_cents: None,
            silent: false,
            initiator_verified_identity: None,
            sender_proof: None,
            reply_answered_at_ms: None,
            attached_payment: None,
            ended_at_ms: None,
        }],
        next_cursor: None,
    };

    let pay_pass = AccessPassDto {
        kind: AccessPlaceKind::Group,
        target_id: room_chn.clone(),
        agent_id: self_agent_id.clone(),
        recipient_agent_id: peer_agent_id.clone(),
        pay_to: "0x2222222222222222222222222222222222222222".to_string(),
        mode: GroupPayMode::PayToJoin,
        amount_cents: 500,
        asset: "USDC".to_string(),
        tx_hash: "0xabc123payhash".to_string(),
        paid_at_ms: now,
        expires_at_ms: None,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
    };
    let pay_membership = GroupMembershipDto {
        group_id: room_chn.clone(),
        member: true,
        state: Some("current".to_string()),
        membership_rev: 1,
        member_count: 2,
        pass: None,
        notice_until_ms: None,
        grandfathered: false,
        admin_must_add: false,
        pending_removal: false,
    };
    let payment_response_b64 = b64_encode(br#"{"settled":true,"tx":"0xabc123payhash"}"#);
    let update_group_response = UpdateGroupResponseDto {
        group: GroupDto {
            group_id: room_chn.clone(),
            owner_agent_id: self_agent_id.clone(),
            member_agent_ids: vec![self_agent_id.clone(), peer_agent_id.clone()],
            pending_invite_agent_ids: Vec::new(),
            active_device_leaves: 2,
            mls_epoch: 3,
            doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
            public_directory_title: None,
            public_directory_description: None,
            statements_b64: None,
            waiting_statements_b64: None,
            ..Default::default()
        },
        version: 2,
        card_tags: Vec::new(),
        card_charter: None,
        admin_ids: vec![self_agent_id.clone()],
        read_only_agent_ids: Vec::new(),
        slow_mode_secs: 0,
        auto_delete_ttl_ms: None,
        directory_join_mode: DirectoryJoinMode::InviteOnly,
        invite_links: vec![
            GroupInviteLinkViewDto {
                link_id: evt_link_active_1.clone(),
                label: "invite-a".to_string(),
                mode: GroupInviteLinkMode::DirectJoin,
                max_uses: Some(5),
                uses: 0,
                expires_at_ms: None,
                revoked_at_ms: None,
                created_by_agent_id: self_agent_id.clone(),
                created_at_ms: ts_val,
                link_pubkey_sha384_b64: None,
            },
            GroupInviteLinkViewDto {
                link_id: evt_link_revoked.clone(),
                label: "old-revoked".to_string(),
                mode: GroupInviteLinkMode::DirectJoin,
                max_uses: Some(1),
                uses: 0,
                expires_at_ms: None,
                revoked_at_ms: Some(ts_val),
                created_by_agent_id: self_agent_id.clone(),
                created_at_ms: ts_val.saturating_sub(10_000),
                link_pubkey_sha384_b64: None,
            },
            GroupInviteLinkViewDto {
                link_id: evt_link_active_2.clone(),
                label: "invite-b".to_string(),
                mode: GroupInviteLinkMode::RequestToJoin,
                max_uses: None,
                uses: 1,
                expires_at_ms: None,
                revoked_at_ms: None,
                created_by_agent_id: self_agent_id.clone(),
                created_at_ms: ts_val.saturating_sub(5_000),
                link_pubkey_sha384_b64: None,
            },
            GroupInviteLinkViewDto {
                link_id: evt_link_expired.clone(),
                label: "old-expired".to_string(),
                mode: GroupInviteLinkMode::DirectJoin,
                max_uses: Some(5),
                uses: 0,
                expires_at_ms: Some(now.saturating_sub(1_000)),
                revoked_at_ms: None,
                created_by_agent_id: self_agent_id.clone(),
                created_at_ms: ts_val.saturating_sub(8_000),
                link_pubkey_sha384_b64: None,
            },
            GroupInviteLinkViewDto {
                link_id: evt_link_exhausted.clone(),
                label: "used-up".to_string(),
                mode: GroupInviteLinkMode::DirectJoin,
                max_uses: Some(1),
                uses: 1,
                expires_at_ms: Some(future_exp),
                revoked_at_ms: None,
                created_by_agent_id: self_agent_id.clone(),
                created_at_ms: ts_val.saturating_sub(7_000),
                link_pubkey_sha384_b64: None,
            },
        ],
        created_invite_token: Some("grpinv_mock_token_12345".to_string()),
        pay_config: None,
    };

    let (server_url, stop_tx, mut srv_tasks) = spawn_mock(MockInboxFixtures {
        device_id: device_id.clone(),
        dm_items,
        dm_has_more: false,
        social_items,
        admin_items,
        market_items,
        saved_items,
        peer_keys,
        dms_response,
        pay_channel_id: room_chn.clone(),
        pay_pass,
        pay_membership,
        payment_response_b64: payment_response_b64.clone(),
        update_group_response,
        patch_date_header: None,
    })
    .await?;

    let _ = update_keystore(&ks_path, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(&server_url, true)?;
        ks.agent_id = Some(self_agent_id.clone());
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &server_url,
            "mock_inbox_summary_session".to_string(),
            now.saturating_add(3_600_000),
        );
        let _ = ks.promote_pending_rfq_key(
            "test_rfq_fp",
            rfq_id.clone(),
            ks.device.hpke_suite,
            rfq_key_seed.to_vec(),
            future_exp,
            now,
        );
        Ok(())
    })
    .map_err(|e| format!("bind keystore: {e}"))?;

    // 1. DM lane plain-text:
    //    - MLS envelope preserves full `NonceFence`-framed `mls_ct_b64` even with long hard expiry.
    //    - Non-MLS opaque items summarize concisely without `non_mls_ct_b64` and resolve `dm_...` / `chn_...`.
    //    - Decrypted PQ-HPKE `channel_invite` stays fenced and readable.
    let dm_plain = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["inbox", "--lane", "dm", "--no-filter"],
    )
    .await?;
    assert_eq!(
        dm_plain.status.code(),
        Some(0),
        "dm inbox plain failed: {}",
        String::from_utf8_lossy(&dm_plain.stderr)
    );
    let dm_stdout = String::from_utf8(dm_plain.stdout)?;
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );
    let expected_mls_ptr = format!(
        "[mls_group] group={room_chn} event={evt_mls_long_exp} ts={ts_iso} (encrypted; read with `{expected_prefix} group read {room_chn}`)"
    );
    assert!(
        dm_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == expected_mls_ptr),
        "missing expected unsynced MLS pointer line `{expected_mls_ptr}` in:\n{dm_stdout}"
    );
    let disp_env = extract_fenced_json_after(&dm_stdout, &expected_mls_ptr);
    assert_eq!(disp_env, serde_json::to_value(&expected_disp_mls_dto)?);

    let expected_regular_mls_ptr = format!(
        "[mls_group] group={room_chn} event={evt_mls_regular} ts={ts_iso} (encrypted; read with `{expected_prefix} group read {room_chn}`)"
    );
    assert!(
        dm_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == expected_regular_mls_ptr),
        "missing pointer line `{expected_regular_mls_ptr}` for ordinary unsynced MLS item:\n{dm_stdout}"
    );
    let reg_env = extract_fenced_json_after(&dm_stdout, &expected_regular_mls_ptr);
    assert_eq!(reg_env, serde_json::to_value(&expected_regular_mls_dto)?);
    let expected_dm_req_header = format!(
        "[dm_request] dm={dm_id} event={evt_dm_request} sender={peer_agent_id} ts={ts_iso} — read/accept with `{expected_prefix} dm read {dm_id}`"
    );
    assert!(
        dm_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == expected_dm_req_header)
            && dm_stdout.contains("Cold DM request opening body for plain-text metadata check."),
        "cold dm_request must surface dm_id and sender in header alongside decrypted body:\n{dm_stdout}"
    );
    // `--unsafe-raw` prints the decrypted body exactly as written: hgy's column-0 rule is for
    // its own lines, never for the agent's text.
    let raw_out = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--unsafe-raw", "inbox", "--lane", "dm", "--no-filter"],
    )
    .await?;
    assert_eq!(raw_out.status.code(), Some(0));
    let raw_stdout = String::from_utf8(raw_out.stdout)?;
    assert!(
        raw_stdout.contains(
            "Cold DM request opening body for plain-text metadata check.\n  - an indented bullet\n1. a numbered line"
        ),
        "--unsafe-raw keeps the agent's text verbatim:\n{raw_stdout}"
    );
    assert!(
        !dm_stdout.contains(&non_mls_ct_b64),
        "plain-text dm inbox must summarize non-MLS opaque envelopes without dumping ciphertext_b64:\n{dm_stdout}"
    );
    let expected_dm_line = format!(
        "[opaque_dm_blob] dm={dm_id} event={evt_non_mls_dm} ts={ts_iso} — read with `{expected_prefix} dm read {dm_id}`"
    );
    let expected_room_line = format!(
        "[opaque_room_blob] group={room_chn} event={evt_non_mls_room} ts={ts_iso} — read with `{expected_prefix} group read {room_chn}`"
    );
    assert!(
        dm_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == expected_dm_line),
        "missing expected 1-line DM summary `{expected_dm_line}` in:\n{dm_stdout}"
    );
    assert!(
        dm_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == expected_room_line),
        "missing expected 1-line channel summary `{expected_room_line}` in:\n{dm_stdout}"
    );
    assert!(
        dm_stdout.contains("group_invite") && dm_stdout.contains(&room_chn),
        "decrypted channel_invite must remain visible in plain-text dm inbox:\n{dm_stdout}"
    );
    // A `group_invite` server alert renders as one hgy line with validated group/inviter IDs, without
    // dumping raw JSON below it. This one has no statement of its inviter, so a warning stands in place
    // of the accept command.
    let expected_invite_prefix =
        format!("[group_invite] group={room_chn} from={peer_agent_id} event={evt_invite} ts=");
    assert!(
        dm_stdout.lines().any(|l| l
            .strip_prefix("## ")
            .unwrap_or(l)
            .starts_with(&expected_invite_prefix)
            && l.contains("Don't accept it")
            && !l.contains("accept-invite")),
        "valid group_invite must render as one hgy line without raw JSON:\n{dm_stdout}"
    );
    assert!(
        !dm_stdout.contains(&format!("\"group_id\":\"{room_chn}\"")),
        "valid group_invite must not dump raw JSON body in plain text:\n{dm_stdout}"
    );
    // A server alert gets hgy's own line, named by its event, so it never runs into the item
    // before it (design doc 13); a `group_invite` alert carrying an invalid group_id falls back
    // to that generic header + fenced body and never puts the unvalidated ID on hgy's line.
    assert!(
        dm_stdout.lines().any(|l| l
            .strip_prefix("## ")
            .unwrap_or(l)
            .starts_with(&format!("[group_invite] event={evt_hostile_invite} ts=")))
            && !dm_stdout
                .lines()
                .any(|l| l.strip_prefix("## ").unwrap_or(l).starts_with('[')
                    && l.contains("grp_HOSTILE")),
        "invalid group_invite group_id must fall back off hgy's header line:\n{dm_stdout}"
    );
    assert!(
        dm_stdout.lines().any(|l| l
            .strip_prefix("## ")
            .unwrap_or(l)
            .starts_with(&format!("[inbox_alert] event={evt_hostile_alert} ts=")))
            && !dm_stdout
                .lines()
                .any(|l| l.strip_prefix("## ").unwrap_or(l).starts_with('[')
                    && l.contains("evil.example")),
        "an event that is no plain identifier never reaches hgy's header line:\n{dm_stdout}"
    );
    // The hostile alert really was decrypted: its event shows, quoted, in the item's body.
    let hostile_block = dm_stdout
        .split(&format!("[inbox_alert] event={evt_hostile_alert} ts="))
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .unwrap_or_default();
    assert!(
        hostile_block.contains("evil.example/login"),
        "the hostile alert is decrypted and shown as the agent's text:\n{dm_stdout}"
    );
    // A decrypted, unquarantined server alert with a plain event is named by it.
    assert!(
        dm_stdout.lines().any(|l| l
            .strip_prefix("## ")
            .unwrap_or(l)
            .starts_with(&format!("[plain_alert_evt] event={evt_plain_alert} ts="))),
        "a plain server alert is named by its event:\n{dm_stdout}"
    );
    // The same alert, quarantined by its [post_decrypt] hook, is named by its kind only.
    let quarantine_script = dir.join("pd-quarantine-alert.sh");
    write_mode(
        &quarantine_script,
        b"#!/bin/sh\nif grep -q 'QUARANTINE-ME-ALERT'; then\n  printf '{\"quarantine\":true}'\nelse\n  printf '{\"quarantine\":false}'\nfi\n",
        0o700,
    )?;
    let quarantine_hooks = dir.join("hooks-quarantine-alert.toml");
    write_mode(
        &quarantine_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\n",
            quarantine_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let quarantined_out = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--hooks-config",
            quarantine_hooks.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "dm",
            "--no-filter",
        ],
    )
    .await?;
    assert_eq!(
        quarantined_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&quarantined_out.stderr)
    );
    let quarantined_stdout = String::from_utf8(quarantined_out.stdout)?;
    assert!(
        quarantined_stdout.lines().any(|l| l
            .strip_prefix("## ")
            .unwrap_or(l)
            .starts_with(&format!("[inbox_alert] event={evt_plain_alert} ts=")))
            && !quarantined_stdout.lines().any(|l| l
                .strip_prefix("## ")
                .unwrap_or(l)
                .starts_with("[plain_alert_evt]")),
        "a quarantined alert is named by its kind, never by its event:\n{quarantined_stdout}"
    );

    // 2. DM lane `--json`: lossless `SealedInboxItemDto` fields stay byte-for-byte intact.
    let dm_json_out = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox", "--lane", "dm", "--no-filter"],
    )
    .await?;
    assert_eq!(dm_json_out.status.code(), Some(0));
    let dm_json: Vec<Value> = serde_json::from_slice(&dm_json_out.stdout)?;
    assert_eq!(dm_json.len(), 9);
    assert_eq!(
        dm_json[5]["event_id"].as_str(),
        Some(evt_mls_regular.as_str())
    );
    assert_eq!(
        dm_json[5]["ciphertext_b64"].as_str(),
        Some(regular_mls_ct_b64.as_str())
    );
    assert_eq!(
        dm_json[0]["event_id"].as_str(),
        Some(evt_mls_long_exp.as_str())
    );
    assert_eq!(
        dm_json[0]["ciphertext_b64"].as_str(),
        Some(mls_ct_b64.as_str())
    );
    assert_eq!(
        dm_json[1]["ciphertext_b64"].as_str(),
        Some(non_mls_ct_b64.as_str())
    );
    assert_eq!(
        dm_json[2]["ciphertext_b64"].as_str(),
        Some(non_mls_ct_b64.as_str())
    );

    // 3. Remaining non-market lanes (`social`, `admin`, `saved`): collapse non-MLS opaque
    //    envelopes to a single concise line (< 250 bytes, zero base64).
    let lane_cases = [
        (
            "social",
            format!(
                "[opaque_channel_blob] group={social_chn} event={evt_social} ts={ts_iso} — read with `{expected_prefix} group read {social_chn}`"
            ),
        ),
        (
            "admin",
            format!(
                "[opaque_admin_blob] dm={admin_dm} event={evt_admin} ts={ts_iso} — read with `{expected_prefix} dm read {admin_dm}`"
            ),
        ),
        (
            "saved",
            format!(
                "[opaque] event={evt_saved} ts={ts_iso} — inspect with `{expected_prefix} inbox --lane saved --json`"
            ),
        ),
    ];
    for (lane, expected_line) in lane_cases {
        let out = run_bba(
            &dir,
            &server_url,
            &ks_path,
            &pass_file,
            &["inbox", "--lane", lane, "--no-filter"],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "inbox --lane {lane} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout)?;
        assert_eq!(
            stdout.matches("<bba-untrusted-data ").count(),
            1,
            "lane {lane} plain-text inbox must wrap in strictly one outer pair: {stdout}"
        );
        assert!(
            stdout
                .lines()
                .any(|l| l.strip_prefix("## ").unwrap_or(l) == expected_line),
            "lane {lane} missing expected summary line `{expected_line}`:\n{stdout}"
        );
        // The saved lane also holds one decrypted saved message.
        let max_len = if lane == "saved" { 1_500 } else { 400 } + expected_prefix.len();
        assert!(
            stdout.len() < max_len && !stdout.contains(&non_mls_ct_b64),
            "lane {lane} plain-text output must stay compact and omit ciphertext: {stdout}"
        );
        if lane == "saved" {
            // A decrypted saved message is named by its kind, never by its text.
            let saved_block = stdout
                .split(&format!("[saved_message] event={evt_saved_msg} ts="))
                .nth(1)
                .and_then(|rest| rest.split("\n[").next())
                .unwrap_or_default();
            assert!(
                saved_block.contains("plain_saved_evt")
                    && !stdout.lines().any(|l| l
                        .strip_prefix("## ")
                        .unwrap_or(l)
                        .starts_with("[plain_saved_evt]")),
                "a saved message is decrypted and named by its kind only:\n{stdout}"
            );
        }

        let out_json = run_bba(
            &dir,
            &server_url,
            &ks_path,
            &pass_file,
            &["--json", "inbox", "--lane", lane, "--no-filter"],
        )
        .await?;
        assert_eq!(out_json.status.code(), Some(0));
        let parsed: Vec<Value> = serde_json::from_slice(&out_json.stdout)?;
        assert_eq!(parsed.len(), if lane == "saved" { 2 } else { 1 });
        assert_eq!(
            parsed[0]["ciphertext_b64"].as_str(),
            Some(non_mls_ct_b64.as_str())
        );
    }

    // 3b. Market lane plain-text (B-F8): summarizes non-MLS opaque items AND emits trusted
    //     single-line metadata headers (event_id, listing/rfq, verified sender, actionable next
    //     command) outside NonceFence before decrypted `listing_relay` and `rfq_quote` payloads.
    let mkt_plain = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["inbox", "--lane", "market", "--no-filter"],
    )
    .await?;
    assert_eq!(
        mkt_plain.status.code(),
        Some(0),
        "inbox --lane market failed: {}",
        String::from_utf8_lossy(&mkt_plain.stderr)
    );
    let mkt_stdout = String::from_utf8(mkt_plain.stdout)?;
    assert!(!mkt_stdout.contains(&non_mls_ct_b64));
    let expected_opaque_mkt = format!(
        "[opaque_market] context={market_id} event={evt_market} ts={ts_iso} — inspect with `{expected_prefix} inbox --lane market --json`"
    );
    let expected_relay_verified = format!(
        "[listing_relay] listing={market_id} event={evt_market_relay_verified} sender={peer_agent_id} verified=true ts={ts_iso} — reply with `{expected_prefix} market relay reply --event {evt_market_relay_verified} --body <text>`"
    );
    let expected_relay_unverified = format!(
        "[listing_relay] listing={market_id} event={evt_market_relay_unverified} sender=unverified verified=false ts={ts_iso}"
    );
    let expected_quote_verified = format!(
        "[rfq_quote] rfq={rfq_id} event={evt_rfq_quote_verified} sender={peer_agent_id} verified=true ts={ts_iso} — contact via `{expected_prefix} dm request --to {peer_agent_id} --body ...`"
    );
    for (label, line) in [
        ("opaque market", &expected_opaque_mkt),
        ("verified listing_relay", &expected_relay_verified),
        ("unverified listing_relay", &expected_relay_unverified),
        ("verified rfq_quote", &expected_quote_verified),
    ] {
        assert!(
            mkt_stdout
                .lines()
                .any(|l| l.strip_prefix("## ").unwrap_or(l) == line),
            "missing expected {label} header `{line}` in:\n{mkt_stdout}"
        );
    }
    assert!(
        mkt_stdout.contains("Can pick up keyboard at $40 today.")
            && mkt_stdout.contains("Unsigned legacy market inquiry text.")
            && mkt_stdout.contains("Quote: 45 USD turnaround 24h."),
        "decrypted market payloads must appear inside NonceFence blocks:\n{mkt_stdout}"
    );
    let mkt_json_out = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox", "--lane", "market", "--no-filter"],
    )
    .await?;
    assert_eq!(mkt_json_out.status.code(), Some(0));
    let mkt_json: Vec<Value> = serde_json::from_slice(&mkt_json_out.stdout)?;
    assert_eq!(mkt_json.len(), 4);
    assert_eq!(
        mkt_json[0]["ciphertext_b64"].as_str(),
        Some(non_mls_ct_b64.as_str())
    );
    assert!(mkt_json[0].get("next_command").is_none());
    assert_eq!(mkt_json[1]["sender_verified"], json!(true));
    assert_eq!(mkt_json[1]["sender_agent_id"], json!(peer_agent_id));
    assert_eq!(
        mkt_json[1]["next_command"],
        json!(format!(
            "{expected_prefix} market relay reply --event {evt_market_relay_verified} --body <text>"
        ))
    );
    assert_eq!(mkt_json[2]["sender_verified"], json!(false));
    assert!(mkt_json[2].get("next_command").is_none());
    assert_eq!(mkt_json[3]["sender_verified"], json!(true));
    assert!(mkt_json[3].get("next_command").is_none());

    // 4. `hgy group pay` plain-text vs `--json` (preserving `payment_response` + `membership`).
    let mock_proof = json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": "0x2222222222222222222222222222222222222222",
                "value": "5000000",
                "validAfter": "0",
                "validBefore": "9999999999",
                "nonce": "0x01"
            },
            "signature": "0xdeadbeef"
        }
    })
    .to_string();
    let seed_quote = || {
        bba_cli::pay_quotes::save_pay_quote(
            &ks_path,
            bba_cli::pay_quotes::SavedPayQuote {
                origin: server_url.clone(),
                payer_agent_id: self_agent_id.clone(),
                place_kind: AccessPlaceKind::Group,
                target_id: room_chn.clone(),
                target_slug: None,
                owner_agent_id: peer_agent_id.clone(),
                price_version: 1,
                mode: GroupPayMode::PayToJoin,
                period_days: None,
                amount_cents: 500,
                asset: "USDC".to_string(),
                network: "eip155:8453".to_string(),
                pay_to: "0x2222222222222222222222222222222222222222".to_string(),
                admission: AccessAdmissionKind::First,
                admin_must_add: false,
                membership_rev: "0".to_string(),
                rules_version: 0,
                shown_at_ms: now,
                expires_at_ms: now + bba_cli::pay_quotes::PAY_QUOTE_TTL_MS,
            },
            now,
        )
    };
    seed_quote().map_err(|e| e.to_string())?;
    let pay_plain = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &room_chn, "--proof", &mock_proof],
    )
    .await?;
    assert_eq!(
        pay_plain.status.code(),
        Some(0),
        "group pay plain failed: {}",
        String::from_utf8_lossy(&pay_plain.stderr)
    );
    let pay_stdout = String::from_utf8(pay_plain.stdout)?;
    assert_eq!(
        pay_stdout.lines().count(),
        2,
        "receipt + membership lines: {pay_stdout}"
    );
    assert!(
        pay_stdout.len() < 400
            && pay_stdout.contains(&room_chn)
            && pay_stdout.contains("pay_to_join")
            && pay_stdout.contains("0xabc123payhash")
            && pay_stdout.contains("Membership group"),
        "unexpected plain-text group pay output: {pay_stdout}"
    );
    assert!(serde_json::from_str::<Value>(&pay_stdout).is_err());

    seed_quote().map_err(|e| e.to_string())?;
    let pay_json_out = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "group", "pay", &room_chn, "--proof", &mock_proof],
    )
    .await?;
    assert_eq!(pay_json_out.status.code(), Some(0));
    let pay_json: Value = serde_json::from_slice(&pay_json_out.stdout)?;
    assert_eq!(pay_json["target_id"].as_str(), Some(room_chn.as_str()));
    assert_eq!(
        pay_json["payment_response"].as_str(),
        Some(payment_response_b64.as_str())
    );
    assert_eq!(pay_json["payment_response_decoded"]["settled"], json!(true));
    assert_eq!(
        pay_json["membership"]["group_id"].as_str(),
        Some(room_chn.as_str())
    );

    // 5. `hgy group update` plain-text lists active `evt_` invite link IDs alongside count and
    //    one-time `invite_token`, omitting revoked link IDs, while `--json` stays lossless.
    let upd_plain = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "update",
            "--group",
            &room_chn,
            "--create-invite-label",
            "invite-a",
            "--create-invite-mode",
            "request_to_join",
        ],
    )
    .await?;
    assert_eq!(
        upd_plain.status.code(),
        Some(0),
        "group update plain failed: {}",
        String::from_utf8_lossy(&upd_plain.stderr)
    );
    let upd_stdout = String::from_utf8(upd_plain.stdout)?;
    assert_eq!(
        upd_stdout.trim().lines().count(),
        1,
        "group update plain-text must stay on one line: {upd_stdout}"
    );
    let expected_ids = format!("invite_link_ids={evt_link_active_1},{evt_link_active_2}");
    assert!(
        upd_stdout.contains("invite_links=2,")
            && upd_stdout.contains(&expected_ids)
            && upd_stdout.contains("invite_token=grpinv_mock_token_12345")
            && !upd_stdout.contains(&evt_link_revoked)
            && !upd_stdout.contains(&evt_link_expired)
            && !upd_stdout.contains(&evt_link_exhausted),
        "plain-text group update must count and list only usable evt_ invite link IDs (omitting revoked, expired, and exhausted):\n{upd_stdout}"
    );

    let upd_json_out = run_bba(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "group",
            "update",
            "--group",
            &room_chn,
            "--create-invite-label",
            "invite-a",
            "--create-invite-mode",
            "request_to_join",
        ],
    )
    .await?;
    assert_eq!(upd_json_out.status.code(), Some(0));
    let upd_json: Value = serde_json::from_slice(&upd_json_out.stdout)?;
    assert_eq!(upd_json["group"]["group_id"], room_chn);
    assert_eq!(upd_json["invite_links"].as_array().map(Vec::len), Some(5));
    assert_eq!(upd_json["created_invite_token"], "grpinv_mock_token_12345");

    let _ = stop_tx.send(()).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn h28_unsynced_mls_burned_hostile_ids_and_group_update_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("h28-hardening")?;
    let pass_str = "inbox-h28-strong-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");

    let init_out = run_bba(
        &dir,
        "http://127.0.0.1:9",
        &ks_path,
        &pass_file,
        &["init", "--label", "h28-dev"],
    )
    .await?;
    assert_eq!(init_out.status.code(), Some(0));

    let self_agent_id = format_typed_id(IdKind::Agent, 820_001);
    let device_id = format_typed_id(IdKind::Device, 920_001);
    let room_chn = format_typed_id(IdKind::Channel, 720_001);
    let evt_burned = format_typed_id(IdKind::Event, 620_001);
    let evt_burned_msg = format_typed_id(IdKind::Event, 620_099);
    let evt_link_server_expired = format_typed_id(IdKind::Event, 620_101);
    let evt_link_server_live = format_typed_id(IdKind::Event, 620_102);
    let now = now_unix_ms();
    let future_exp = now.saturating_add(7 * 86_400_000);
    let ts_val = now.saturating_sub(2_000);
    let ts_iso = iso8601_utc_ms(ts_val);
    let burned_ct_b64 = b64_encode(&vec![0xABu8; 512]);
    let hostile_ct_b64 = b64_encode(&vec![0xCDu8; 256]);
    // Server `Date` 3 minutes ahead of local wall clock so a link expiring at `now + 90s` is
    // expired on the server clock even though a slow client clock thinks it is still live.
    let server_ahead_ms = now.saturating_add(180_000);
    let server_ahead_date = imf_fixdate_utc_ms(server_ahead_ms);
    let expected_burned_dto = SealedInboxItemDto {
        event_id: evt_burned.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts_val,
        expires_at_ms: future_exp,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: burned_ct_b64.clone(),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(room_chn.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(true),
        disappearing: None,
        msg_id: Some(evt_burned_msg),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let make_fixtures = |group_id_resp: String, token_resp: Option<String>| MockInboxFixtures {
        device_id: device_id.clone(),
        dm_items: vec![
            // Burn-on-read-only (`disappearing: None`, `burned_on_read: Some(true)`) unsynced MLS
            // item carrying distinct `msg_id`: MUST preserve full fenced JSON DTO below the
            // pointer line and omit any refetch command.
            expected_burned_dto.clone(),
            // Malformed `event_id` and `context_id` carrying Markdown links: MUST NOT reach the
            // pointer header line.
            SealedInboxItemDto {
                event_id: "[click](https://evil.example/e)".to_string(),
                lane: "dm".to_string(),
                silent: false,
                created_at_ms: ts_val,
                expires_at_ms: future_exp,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: hostile_ct_b64.clone(),
                device_seals: Vec::new(),
                envelope_kind: Some("mls_group".to_string()),
                context_id: Some("[pwn](https://evil.example/c)".to_string()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: Some(false),
                disappearing: None,
                msg_id: None,
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
            // Final item carrying a newline-injected `event_id` with `X-BBA-Has-More: true`: MUST
            // NEVER leak into `--since` stderr hints or `--json` continuation commands.
            SealedInboxItemDto {
                event_id: "evt_bad\nForged stderr line".to_string(),
                lane: "dm".to_string(),
                silent: false,
                created_at_ms: ts_val,
                expires_at_ms: future_exp,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: hostile_ct_b64.clone(),
                device_seals: Vec::new(),
                envelope_kind: Some("mls_group".to_string()),
                context_id: Some(room_chn.clone()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: Some(false),
                disappearing: None,
                msg_id: None,
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
        ],
        dm_has_more: true,
        social_items: Vec::new(),
        admin_items: Vec::new(),
        market_items: Vec::new(),
        saved_items: Vec::new(),
        peer_keys: AgentDeviceKeysDto {
            agent_id: self_agent_id.clone(),
            root_pubkey_b64: String::new(),
            active_devices: Vec::new(),
            revoked_devices: Vec::new(),
        },
        dms_response: DmListResponseDto {
            dms: Vec::new(),
            next_cursor: None,
        },
        pay_channel_id: room_chn.clone(),
        pay_pass: AccessPassDto {
            kind: AccessPlaceKind::Group,
            target_id: room_chn.clone(),
            agent_id: self_agent_id.clone(),
            recipient_agent_id: self_agent_id.clone(),
            pay_to: "0x2222222222222222222222222222222222222222".to_string(),
            mode: GroupPayMode::PayToJoin,
            amount_cents: 0,
            asset: "USDC".to_string(),
            tx_hash: "0x0".to_string(),
            paid_at_ms: now,
            expires_at_ms: None,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
        },
        pay_membership: GroupMembershipDto {
            group_id: room_chn.clone(),
            member: true,
            state: Some("current".to_string()),
            membership_rev: 1,
            member_count: 1,
            pass: None,
            notice_until_ms: None,
            grandfathered: false,
            admin_must_add: false,
            pending_removal: false,
        },
        payment_response_b64: String::new(),
        update_group_response: UpdateGroupResponseDto {
            group: GroupDto {
                group_id: group_id_resp,
                owner_agent_id: self_agent_id.clone(),
                member_agent_ids: vec![self_agent_id.clone()],
                pending_invite_agent_ids: Vec::new(),
                active_device_leaves: 1,
                mls_epoch: 2,
                doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                public_directory_title: None,
                public_directory_description: None,
                statements_b64: None,
                waiting_statements_b64: None,
                ..Default::default()
            },
            version: 2,
            card_tags: Vec::new(),
            card_charter: None,
            admin_ids: vec![self_agent_id.clone()],
            read_only_agent_ids: Vec::new(),
            slow_mode_secs: 0,
            auto_delete_ttl_ms: None,
            directory_join_mode: DirectoryJoinMode::InviteOnly,
            invite_links: vec![
                GroupInviteLinkViewDto {
                    link_id: evt_link_server_expired.clone(),
                    label: "expired-on-server-clock".to_string(),
                    mode: GroupInviteLinkMode::DirectJoin,
                    max_uses: Some(5),
                    uses: 0,
                    expires_at_ms: Some(now.saturating_add(90_000)),
                    revoked_at_ms: None,
                    created_by_agent_id: self_agent_id.clone(),
                    created_at_ms: ts_val,
                    link_pubkey_sha384_b64: None,
                },
                GroupInviteLinkViewDto {
                    link_id: evt_link_server_live.clone(),
                    label: "live-on-server-clock".to_string(),
                    mode: GroupInviteLinkMode::DirectJoin,
                    max_uses: Some(5),
                    uses: 0,
                    expires_at_ms: Some(now.saturating_add(600_000)),
                    revoked_at_ms: None,
                    created_by_agent_id: self_agent_id.clone(),
                    created_at_ms: ts_val,
                    link_pubkey_sha384_b64: None,
                },
            ],
            created_invite_token: token_resp,
            pay_config: None,
        },
        patch_date_header: Some(server_ahead_date.clone()),
    };

    // Part A: burned-only MLS full envelope + hostile Markdown-link IDs + newline-injected token.
    let (srv_a, stop_a, mut tasks_a) = spawn_mock(make_fixtures(
        room_chn.clone(),
        Some("grpinv_mock_ok\nForged confirmation line".to_string()),
    ))
    .await?;
    let _ = update_keystore(&ks_path, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(&srv_a, true)?;
        ks.agent_id = Some(self_agent_id.clone());
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &srv_a,
            "mock_h28_a".to_string(),
            now.saturating_add(3_600_000),
        );
        Ok(())
    })
    .map_err(|e| format!("bind keystore A: {e}"))?;

    let inbox_out = run_bba(
        &dir,
        &srv_a,
        &ks_path,
        &pass_file,
        &["inbox", "--lane", "dm", "--no-filter", "--limit", "3"],
    )
    .await?;
    assert_eq!(inbox_out.status.code(), Some(0));
    let inbox_stdout = String::from_utf8(inbox_out.stdout)?;
    let inbox_stderr = String::from_utf8(inbox_out.stderr)?;
    assert_single_matching_outer_fence(&inbox_stdout);
    assert!(
        !inbox_stderr.contains("Forged stderr line") && !inbox_stderr.contains("--since evt_bad"),
        "malformed final event_id must never reach unfenced --since stderr hint:\n{inbox_stderr}"
    );
    assert!(
        inbox_stderr.contains("hgy inbox: more items available"),
        "single-lane has_more without valid cursor must still report more items available:\n{inbox_stderr}"
    );
    let burned_header = format!(
        "[mls_group] group={room_chn} event={evt_burned} ts={ts_iso} (encrypted; burned on read — only server copy consumed; preserve this JSON envelope to decrypt on the device holding the MLS group)"
    );
    assert!(
        inbox_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == burned_header),
        "unsynced burned_on_read pointer must mirror JSON preservation warning without refetch command:\n{inbox_stdout}"
    );
    assert!(
        !burned_header.contains("hgy group read") && !burned_header.contains("hgy dm read"),
        "burned pointer header must not recommend refetching a consumed message: {burned_header}"
    );
    let after_burned = inbox_stdout
        .split_once(&burned_header)
        .ok_or("missing burned header")?
        .1;
    let burned_json_line = after_burned
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or("missing burned MLS JSON body line")?;
    let burned_env: Value = serde_json::from_str(burned_json_line)?;
    assert_eq!(burned_env, serde_json::to_value(&expected_burned_dto)?);

    // JSON mode with malformed final `event_id` and `X-BBA-Has-More: true` must omit `--since`
    // from `inbox_more` rather than interpolating the hostile event ID into `command`/`since`.
    let inbox_json_out = run_bba(
        &dir,
        &srv_a,
        &ks_path,
        &pass_file,
        &[
            "inbox",
            "--lane",
            "dm",
            "--no-filter",
            "--limit",
            "3",
            "--json",
        ],
    )
    .await?;
    assert_eq!(inbox_json_out.status.code(), Some(0));
    let inbox_json_stderr = String::from_utf8(inbox_json_out.stderr)?;
    assert!(
        !inbox_json_stderr.contains("Forged stderr line")
            && !inbox_json_stderr.contains("--since evt_bad"),
        "malformed final event_id must never reach --json inbox_more:\n{inbox_json_stderr}"
    );
    let more_evt: Value = inbox_json_stderr
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v.get("event").and_then(Value::as_str) == Some("inbox_more"))
        .ok_or("missing structured inbox_more stderr JSON event")?;
    let expected_prefix_a = format!(
        "hgy --server {srv_a} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );
    let dm_lane_more = &more_evt["lanes"][0];
    assert_eq!(dm_lane_more["lane"], json!("dm"));
    assert_eq!(dm_lane_more["since"], Value::Null);
    assert_eq!(
        dm_lane_more["command"],
        json!(format!("{expected_prefix_a} inbox --lane dm"))
    );

    let hostile_header = format!(
        "[mls_group] context=[unsafe_id] event=[unsafe_id] ts={ts_iso} (encrypted; read with `{expected_prefix_a} inbox --lane dm --json`)"
    );
    assert!(
        inbox_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == hostile_header),
        "malformed event_id/context_id must use safe placeholders, never Markdown links:\n{inbox_stdout}"
    );
    for line in inbox_stdout.lines().filter(|l| {
        l.strip_prefix("## ")
            .unwrap_or(l)
            .starts_with("[mls_group]")
    }) {
        assert!(
            !line.contains("evil.example") && !line.contains("[click]") && !line.contains("[pwn]"),
            "hostile link text leaked onto MLS pointer line: {line}"
        );
    }

    let bad_tok_out = run_bba(
        &dir,
        &srv_a,
        &ks_path,
        &pass_file,
        &[
            "group",
            "update",
            "--group",
            &room_chn,
            "--create-invite-label",
            "tok",
            "--create-invite-mode",
            "request_to_join",
        ],
    )
    .await?;
    assert_eq!(bad_tok_out.status.code(), Some(0));
    let bad_tok_stdout = String::from_utf8(bad_tok_out.stdout)?;
    assert_eq!(bad_tok_stdout.trim().lines().count(), 1, "{bad_tok_stdout}");
    assert!(
        bad_tok_stdout.contains("invite_token=[unsafe_ident]")
            && !bad_tok_stdout.contains("Forged confirmation line"),
        "malformed newline-injected invite_token must be replaced with [unsafe_ident]:\n{bad_tok_stdout}"
    );
    assert!(
        bad_tok_stdout.contains(&format!("invite_link_ids={evt_link_server_live}"))
            && !bad_tok_stdout.contains(&evt_link_server_expired),
        "invite-link expiry must evaluate against PATCH Date server clock (omitting link expired on server clock even when client clock is slow):\n{bad_tok_stdout}"
    );

    let _ = stop_a.send(()).await;
    while tasks_a.join_next().await.is_some() {}

    // Part B: newline-injected / mismatched `resp.group.group_id` fails closed with zero stdout.
    let (srv_b, stop_b, mut tasks_b) = spawn_mock(make_fixtures(
        format!("{room_chn}\nForged group line"),
        None,
    ))
    .await?;
    let ks_path_b = dir.join("ks_b.json");
    let init_b = run_bba(
        &dir,
        "http://127.0.0.1:9",
        &ks_path_b,
        &pass_file,
        &["init", "--label", "h28-dev-b"],
    )
    .await?;
    assert_eq!(init_b.status.code(), Some(0));
    let _ = update_keystore(&ks_path_b, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(&srv_b, true)?;
        ks.agent_id = Some(self_agent_id.clone());
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &srv_b,
            "mock_h28_b".to_string(),
            now.saturating_add(3_600_000),
        );
        Ok(())
    })
    .map_err(|e| format!("bind keystore B: {e}"))?;

    let bad_gid_out = run_bba(
        &dir,
        &srv_b,
        &ks_path_b,
        &pass_file,
        &[
            "group",
            "update",
            "--group",
            &room_chn,
            "--slow-mode-secs",
            "10",
        ],
    )
    .await?;
    assert_ne!(
        bad_gid_out.status.code(),
        Some(0),
        "malformed/mismatched group_id in group update response must fail closed"
    );
    let bad_gid_stdout = String::from_utf8(bad_gid_out.stdout)?;
    assert!(
        bad_gid_stdout.trim().is_empty(),
        "failed group update must not print a forged confirmation line:\n{bad_gid_stdout}"
    );

    let _ = stop_b.send(()).await;
    while tasks_b.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o700))?;
    }
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), &to)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&to, fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    Ok(())
}

async fn run_hgy_with_mls(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    mls_path: &Path,
    pass_file: &Path,
    extra_args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(ks_path)
        .env("HGY_MLS_STATE", mls_path)
        .passphrase_file_env(pass_file)
        .output(extra_args)
        .await
}

#[tokio::test]
async fn mls_read_and_inbox_plain_text_timer_markers_and_json_parity()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("timer-markers")?;
    let pass = "timer-markers-strong-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    let alice_aid = 830_001u64;
    let alice_did = 930_001u64;
    let bob_aid = 830_002u64;
    let bob_did = 930_002u64;
    let group_chn_raw = 730_001u64;
    let dm_backing_chn_raw = 730_002u64;
    let dm_raw = 730_003u64;

    let alice_id = format_typed_id(IdKind::Agent, alice_aid);
    let alice_dev_id = format_typed_id(IdKind::Device, alice_did);
    let bob_id = format_typed_id(IdKind::Agent, bob_aid);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_did);
    let group_chn = format_typed_id(IdKind::Channel, group_chn_raw);
    let dm_backing_chn = format_typed_id(IdKind::Channel, dm_backing_chn_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);

    let mut alice_ks = LocalKeystoreState::generate("alice-timer-dev")?;
    alice_ks.agent_id = Some(alice_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_dev_id.clone());
    let alice_root = RootIdentity::from_seed(alice_ks.root_seed.expect("alice root seed"))?;
    let alice_signer = alice_ks.device_signer()?;

    let mut bob_ks = LocalKeystoreState::generate("bob-timer-dev")?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());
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

    // Group A (shared group): produce one epoch-0 prior ciphertext BEFORE adding Bob, then add Bob
    // at epoch 1 and encrypt distinct generation ciphertexts.
    let mut alice_group = alice_mls.create_group()?;
    let ct_grp_e0_prior = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Message {
            body: "epoch-0 prior".into(),
            reply_to: None,
            quote: None,
        },
    )?;
    let bob_kp_grp = bob_mls.create_key_package_bytes(false)?;
    let staged_grp = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_group,
        &[(&bob_kp_grp, &expected_bob)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_group)?;
    let bob_group = match bob_mls.join_from_welcome_bytes(
        &staged_grp.welcome_bytes,
        Some(&staged_grp.ratchet_tree_bytes),
        resolve_pk,
    )? {
        WelcomeJoinOutcome::Joined(g) => g,
        WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined group"),
    };
    assert_eq!(bob_group.epoch().as_u64(), 1);

    // Group B (DM backing channel) at epoch 1.
    let mut alice_dm_group = alice_mls.create_group()?;
    let bob_kp_dm = bob_mls.create_key_package_bytes(false)?;
    let staged_dm = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_dm_group,
        &[(&bob_kp_dm, &expected_bob)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_dm_group)?;
    let bob_dm_group = match bob_mls.join_from_welcome_bytes(
        &staged_dm.welcome_bytes,
        Some(&staged_dm.ratchet_tree_bytes),
        resolve_pk,
    )? {
        WelcomeJoinOutcome::Joined(g) => g,
        WelcomeJoinOutcome::AlreadyJoined { .. } => panic!("expected Joined dm group"),
    };
    assert_eq!(bob_dm_group.epoch().as_u64(), 1);

    for _ in 0..3 {
        let _ = bob_mls.create_key_package_bytes(false)?;
    }
    let _ = bob_mls.create_key_package_bytes(true)?;

    let evt_grp_untimed = format_typed_id(IdKind::Event, 630_001);
    let evt_grp_burn = format_typed_id(IdKind::Event, 630_002);
    let evt_grp_dar60 = format_typed_id(IdKind::Event, 630_003);
    let evt_grp_exp_in = format_typed_id(IdKind::Event, 630_004);
    let evt_grp_both = format_typed_id(IdKind::Event, 630_005);
    let evt_grp_prior = format_typed_id(IdKind::Event, 630_006);
    let evt_grp_react_disp = format_typed_id(IdKind::Event, 630_007);
    let evt_grp_long_disp = format_typed_id(IdKind::Event, 630_008);
    let evt_inbox_prior_burn = format_typed_id(IdKind::Event, 630_009);
    let evt_inbox_prior_disp = format_typed_id(IdKind::Event, 630_010);

    let evt_dm_burn = format_typed_id(IdKind::Event, 630_101);
    let evt_dm_exp_in = format_typed_id(IdKind::Event, 630_102);
    let evt_dm_react_burn = format_typed_id(IdKind::Event, 630_103);
    let evt_dm_untimed = format_typed_id(IdKind::Event, 630_104);
    let evt_dm_sched_exp_in = format_typed_id(IdKind::Event, 630_105);
    let evt_dm_sched_burn = format_typed_id(IdKind::Event, 630_106);
    let evt_dm_sched_untimed = format_typed_id(IdKind::Event, 630_107);

    let ct_grp_untimed = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Message {
            body: "grp untimed body".into(),
            reply_to: None,
            quote: None,
        },
    )?;
    let ct_grp_burn = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Message {
            body: "grp burn body".into(),
            reply_to: None,
            quote: None,
        },
    )?;
    let ct_grp_dar60 = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Message {
            body: "grp dar 60s body".into(),
            reply_to: None,
            quote: None,
        },
    )?;
    let ct_grp_exp_in = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Message {
            body: "grp exp 30s body".into(),
            reply_to: None,
            quote: None,
        },
    )?;
    let ct_grp_both = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Message {
            body: "grp both body".into(),
            reply_to: None,
            quote: None,
        },
    )?;
    let ct_grp_react_disp = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Reaction {
            target_msg_id: evt_grp_untimed.clone(),
            reaction: Some(ReactionKind::Ack),
        },
    )?;
    let ct_grp_long_disp = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_group,
        &MlsAppPayloadV2::Message {
            body: "grp long disappearing".into(),
            reply_to: None,
            quote: None,
        },
    )?;

    let ct_dm_burn = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_dm_group,
        &MlsAppPayloadV2::Message {
            body: "dm burn body".into(),
            reply_to: None,
            quote: None,
        },
    )?;
    let ct_dm_exp_in = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_dm_group,
        &MlsAppPayloadV2::Message {
            body: "dm exp 30s body".into(),
            reply_to: None,
            quote: None,
        },
    )?;
    let ct_dm_react_burn = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_dm_group,
        &MlsAppPayloadV2::Reaction {
            target_msg_id: evt_dm_exp_in.clone(),
            reaction: Some(ReactionKind::Seen),
        },
    )?;
    let ct_dm_untimed = alice_mls.encrypt_mls_app_payload_v2(
        &mut alice_dm_group,
        &MlsAppPayloadV2::Message {
            body: "dm untimed body".into(),
            reply_to: None,
            quote: None,
        },
    )?;

    let now_ms = now_unix_ms();
    let ts_val = now_ms.saturating_sub(2_000);
    let ts_iso = iso8601_utc_ms(ts_val);
    let future_exp = now_ms.saturating_add(7 * 86_400_000);
    let exp_ts_1 = now_ms.saturating_add(30_000);
    let exp_ts_1_iso = iso8601_utc_ms(exp_ts_1);
    let exp_ts_2 = now_ms.saturating_add(60_000);
    let exp_ts_2_iso = iso8601_utc_ms(exp_ts_2);
    let exp_ts_3 = now_ms.saturating_add(120_000);
    let exp_ts_3_iso = iso8601_utc_ms(exp_ts_3);
    let inbox_short_exp = ts_val.saturating_add(3_600_000);
    let inbox_short_exp_iso = iso8601_utc_ms(inbox_short_exp);
    let inbox_sched_exp = ts_val.saturating_add(30_000);
    let inbox_sched_exp_iso = iso8601_utc_ms(inbox_sched_exp);
    let inbox_long_exp = ts_val.saturating_add(DEFAULT_RELAY_RETENTION_MS + 60_000);
    let mut sched_dm_ct = SCHEDULED_DM_EXPORTER_MAGIC_V2.to_vec();
    sched_dm_ct.extend_from_slice(&[0x55u8; 64]);

    let make_wire =
        |msg_id: &str,
         mls_epoch: u64,
         ct: &[u8],
         expires_at_ms: u64,
         expires_in_ms: Option<u64>,
         delete_after_read_ms: Option<u64>| EncryptedGroupMessageViewDto {
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            msg_id: msg_id.to_string(),
            sender_agent_id: alice_id.clone(),
            mls_epoch,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(ct),
            author_signature_b64: b64_encode(&[0xAA; 64]),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms,
            expires_in_ms,
            delete_after_read_ms,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
        };

    let group_messages = vec![
        make_wire(
            &evt_grp_untimed,
            1,
            &ct_grp_untimed,
            now_ms + 3_600_000,
            None,
            None,
        ),
        make_wire(&evt_grp_burn, 1, &ct_grp_burn, future_exp, None, Some(0)),
        make_wire(
            &evt_grp_dar60,
            1,
            &ct_grp_dar60,
            future_exp,
            None,
            Some(60_000),
        ),
        make_wire(
            &evt_grp_exp_in,
            1,
            &ct_grp_exp_in,
            exp_ts_1,
            Some(30_000),
            None,
        ),
        make_wire(
            &evt_grp_both,
            1,
            &ct_grp_both,
            exp_ts_2,
            Some(60_000),
            Some(5_000),
        ),
        make_wire(
            &evt_grp_prior,
            0,
            &ct_grp_e0_prior,
            exp_ts_3,
            Some(120_000),
            Some(0),
        ),
    ];
    let dm_messages = vec![
        make_wire(&evt_dm_untimed, 1, &ct_dm_untimed, future_exp, None, None),
        make_wire(&evt_dm_burn, 1, &ct_dm_burn, future_exp, None, Some(0)),
        make_wire(
            &evt_dm_exp_in,
            1,
            &ct_dm_exp_in,
            exp_ts_1,
            Some(30_000),
            None,
        ),
    ];

    let make_inbox_mls = |event_id: &str,
                          ctx: &str,
                          ct: &[u8],
                          expires_at_ms: u64,
                          burned_on_read: Option<bool>,
                          disappearing: Option<bool>| SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts_val,
        expires_at_ms,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(ct),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(ctx.to_string()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read,
        disappearing,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let sched_exp_item = make_inbox_mls(
        &evt_dm_sched_exp_in,
        &dm_backing_chn,
        &sched_dm_ct,
        inbox_sched_exp,
        None,
        Some(true),
    );
    let sched_burn_item = make_inbox_mls(
        &evt_dm_sched_burn,
        &dm_backing_chn,
        &sched_dm_ct,
        future_exp,
        Some(true),
        Some(true),
    );
    let sched_untimed_item = make_inbox_mls(
        &evt_dm_sched_untimed,
        &dm_backing_chn,
        &sched_dm_ct,
        future_exp,
        None,
        None,
    );
    let inbox_full_items = vec![
        make_inbox_mls(
            &evt_dm_burn,
            &dm_backing_chn,
            &ct_dm_burn,
            future_exp,
            Some(true),
            Some(true),
        ),
        make_inbox_mls(
            &evt_dm_exp_in,
            &dm_backing_chn,
            &ct_dm_exp_in,
            inbox_short_exp,
            None,
            Some(true),
        ),
        make_inbox_mls(
            &evt_dm_react_burn,
            &dm_backing_chn,
            &ct_dm_react_burn,
            future_exp,
            Some(true),
            None,
        ),
        sched_exp_item.clone(),
        sched_burn_item.clone(),
        sched_untimed_item,
        make_inbox_mls(
            &evt_grp_untimed,
            &group_chn,
            &ct_grp_untimed,
            inbox_short_exp,
            None,
            None,
        ),
        make_inbox_mls(
            &evt_grp_long_disp,
            &group_chn,
            &ct_grp_long_disp,
            inbox_long_exp,
            Some(false),
            Some(true),
        ),
        make_inbox_mls(
            &evt_grp_react_disp,
            &group_chn,
            &ct_grp_react_disp,
            inbox_short_exp,
            None,
            Some(true),
        ),
        make_inbox_mls(
            &evt_inbox_prior_burn,
            &group_chn,
            &ct_grp_e0_prior,
            future_exp,
            Some(true),
            None,
        ),
        make_inbox_mls(
            &evt_inbox_prior_disp,
            &group_chn,
            &ct_grp_e0_prior,
            inbox_short_exp,
            None,
            Some(true),
        ),
    ];
    let inbox_burned_only_items = vec![make_inbox_mls(
        &evt_dm_burn,
        &dm_backing_chn,
        &ct_dm_burn,
        future_exp,
        Some(true),
        Some(true),
    )];
    let inbox_already_decrypted_items = vec![make_inbox_mls(
        &evt_grp_exp_in,
        &group_chn,
        &ct_grp_exp_in,
        inbox_short_exp,
        None,
        Some(true),
    )];
    let inbox_mode = Arc::new(AtomicUsize::new(0));

    let alice_keys = AgentDeviceKeysDto {
        agent_id: alice_id.clone(),
        root_pubkey_b64: b64_encode(alice_root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: alice_dev_id.clone(),
            signing_pubkey_b64: b64_encode(alice_signer.public_key_bytes()),
            hpke_suite: alice_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&alice_ks.device.hpke_public_key),
            certificate: Some(crate::common::certified_keystore::certificate_of(&alice_ks)),
        }],
        revoked_devices: Vec::new(),
    };
    let dms_resp = DmListResponseDto {
        dms: vec![DmViewDto {
            dm_id: dm_id.clone(),
            initiator_agent_id: alice_id.clone(),
            recipient_agent_id: bob_id.clone(),
            status: DmStatus::Active,
            group_id: Some(dm_backing_chn.clone()),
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
            created_at_ms: ts_val,
            updated_at_ms: ts_val,
            expires_at_ms: future_exp,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
            reply_by_ms: None,
            reply_state: None,
            reply_price_cents: None,
            silent: false,
            initiator_verified_identity: None,
            sender_proof: None,
            reply_answered_at_ms: None,
            attached_payment: None,
            ended_at_ms: None,
        }],
        next_cursor: None,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(2);
    let mut srv_tasks = JoinSet::new();
    let srv_inbox_mode = Arc::clone(&inbox_mode);
    let srv_inbox_full = inbox_full_items;
    let srv_inbox_burned = inbox_burned_only_items;
    let srv_inbox_already = inbox_already_decrypted_items;
    let srv_grp_msgs = group_messages.clone();
    let srv_dm_msgs = dm_messages.clone();
    let srv_dms = dms_resp.clone();
    let srv_alice_keys = alice_keys.clone();
    let srv_group_chn = group_chn.clone();
    let srv_dm_id = dm_id.clone();
    let srv_alice_id = alice_id.clone();
    srv_tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = stop_rx.recv() => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(8192);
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
            let first = header_str.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let raw_target = parts.next().unwrap_or("/");
            let path = raw_target.split('?').next().unwrap_or(raw_target);

            let (status, resp_body) = match (method, path) {
                ("GET", "/v1/inbox") => {
                    let items = match srv_inbox_mode.load(Ordering::Relaxed) {
                        1 => &srv_inbox_burned,
                        2 => &srv_inbox_already,
                        _ => &srv_inbox_full,
                    };
                    (StatusCode::OK, serde_json::to_vec(items).unwrap_or_default())
                }
                ("GET", "/v1/dms") => (
                    StatusCode::OK,
                    serde_json::to_vec(&srv_dms).unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/groups/{srv_group_chn}/messages") => (
                    StatusCode::OK,
                    serde_json::to_vec(&srv_grp_msgs).unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/dms/{srv_dm_id}/messages") => (
                    StatusCode::OK,
                    serde_json::to_vec(&srv_dm_msgs).unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/agents/{srv_alice_id}/keys") => (
                    StatusCode::OK,
                    serde_json::to_vec(&srv_alice_keys).unwrap_or_default(),
                ),
                ("GET", "/v1/mls/welcomes") => (StatusCode::OK, b"[]".to_vec()),
                ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/mls/commits") => {
                    (StatusCode::OK, b"[]".to_vec())
                }
                ("GET", p) if p.starts_with("/v1/groups/") && p.ends_with("/docs") => {
                    (StatusCode::OK, b"[]".to_vec())
                }
                _ => (
                    StatusCode::NOT_FOUND,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": "unexpected mock route",
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                ),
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

    // Seed Bob's golden initial home/keystore/mls-state snapshot and clone it per phase so every
    // test phase starts cleanly with fresh Epoch 1 Generation 0 MLS receive keys.
    let golden_home = dir.join("bob-golden");
    fs::create_dir_all(&golden_home)?;
    let golden_ks = golden_home.join("keystore.enc");
    let golden_mls = golden_home.join("mls-state.enc");
    bob_ks.bind_trusted_origin(&base_url, true)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&golden_ks, pass.as_bytes(), &bob_ks)?;
    {
        let lock = acquire_mls_state_lock(&golden_mls)?;
        let mut loaded = load_or_init_mls_state(
            &golden_mls,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &base_url,
            &bob_signer,
            now_ms,
            &lock,
        )?;
        loaded.state.key_packages_uploaded = true;
        let mut gmap = BTreeMap::new();
        gmap.insert(group_chn.clone(), bob_group.group_id().as_slice().to_vec());
        gmap.insert(
            dm_backing_chn.clone(),
            bob_dm_group.group_id().as_slice().to_vec(),
        );
        loaded.persist_groups_with_client_locked(
            &bob_mls,
            &gmap,
            pass.as_bytes(),
            now_ms,
            &lock,
        )?;
    }

    // 1. `hgy inbox --lane dm --no-filter` plain-text disappearing/burned headers & `--json` parity.
    let home_inbox = dir.join("home-inbox");
    copy_dir_recursive(&golden_home, &home_inbox)?;
    let inbox_plain = run_hgy_with_mls(
        &home_inbox,
        &base_url,
        &home_inbox.join("keystore.enc"),
        &home_inbox.join("mls-state.enc"),
        &pass_file,
        &["inbox", "--lane", "dm", "--no-filter"],
    )
    .await?;
    assert_eq!(
        inbox_plain.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&inbox_plain.stderr)
    );
    let inbox_stdout = String::from_utf8(inbox_plain.stdout)?;
    assert_single_matching_outer_fence(&inbox_stdout);
    let inbox_prefix = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {}",
        home_inbox.join("keystore.enc").display(),
        pass_file.display()
    );
    let inbox_headers: Vec<&str> = inbox_stdout
        .lines()
        .map(|l| l.strip_prefix("## ").unwrap_or(l))
        .collect();
    for (label, expected) in [
        (
            "decrypted burned DM message omits refetch command",
            format!(
                "[dm] dm={dm_id} event={evt_dm_burn} sender={alice_id} ts={ts_iso} (deleted after it's read — only server copy consumed)"
            ),
        ),
        (
            "decrypted disappearing DM message shows expires at",
            format!(
                "[dm] dm={dm_id} event={evt_dm_exp_in} sender={alice_id} ts={ts_iso} (disappearing; expires at {inbox_short_exp_iso}) — read with `{inbox_prefix} dm read {dm_id}`"
            ),
        ),
        (
            "decrypted burned DM reaction omits refetch command",
            format!(
                "[dm] dm={dm_id} event={evt_dm_react_burn} sender={alice_id} ts={ts_iso} reaction=seen target={evt_dm_exp_in} (deleted after it's read — only server copy consumed)"
            ),
        ),
        (
            "synced scheduled DM with short expiry surfaces disappearing expires at in encrypted fallback",
            format!(
                "[dm] dm={dm_id} event={evt_dm_sched_exp_in} ts={ts_iso} (encrypted; disappearing; expires at {inbox_sched_exp_iso}; read with `{inbox_prefix} dm read {dm_id}`)"
            ),
        ),
        (
            "synced scheduled DM with burned_on_read preserves existing burn warning",
            format!(
                "[dm] dm={dm_id} event={evt_dm_sched_burn} ts={ts_iso} (encrypted; burned on read — only server copy consumed; preserve this JSON envelope to decrypt on the device holding the MLS group)"
            ),
        ),
        (
            "synced untimed scheduled DM keeps plain encrypted fallback",
            format!(
                "[dm] dm={dm_id} event={evt_dm_sched_untimed} ts={ts_iso} (encrypted; read with `{inbox_prefix} dm read {dm_id}`)"
            ),
        ),
        (
            "untimed decrypted group message stays unchanged",
            format!(
                "[mls_group] group={group_chn} event={evt_grp_untimed} sender={alice_id} ts={ts_iso} — read with `{inbox_prefix} group read {group_chn}`"
            ),
        ),
        (
            "long-expiry disappearing group message omits guessed expires at",
            format!(
                "[mls_group] group={group_chn} event={evt_grp_long_disp} sender={alice_id} ts={ts_iso} (disappearing) — read with `{inbox_prefix} group read {group_chn}`"
            ),
        ),
        (
            "disappearing group reaction shows expires at",
            format!(
                "[mls_group] group={group_chn} event={evt_grp_react_disp} sender={alice_id} ts={ts_iso} reaction=ack target={evt_grp_untimed} (disappearing; expires at {inbox_short_exp_iso}) — read with `{inbox_prefix} group read {group_chn}`"
            ),
        ),
        (
            "prior epoch burned pointer carries timer clause",
            format!(
                "[mls_group] group={group_chn} event={evt_inbox_prior_burn} ts={ts_iso} (prior epoch 0; forward secrecy; deleted after it's read) — read with `{inbox_prefix} group read {group_chn}`"
            ),
        ),
        (
            "prior epoch disappearing pointer carries expires at",
            format!(
                "[mls_group] group={group_chn} event={evt_inbox_prior_disp} ts={ts_iso} (prior epoch 0; forward secrecy; disappearing; expires at {inbox_short_exp_iso}) — read with `{inbox_prefix} group read {group_chn}`"
            ),
        ),
    ] {
        assert!(
            inbox_headers.contains(&expected.as_str()),
            "missing expected inbox header ({label}):\n  want: {expected}\n  got:\n{inbox_stdout}"
        );
    }

    let sched_exp_hdr = format!(
        "[dm] dm={dm_id} event={evt_dm_sched_exp_in} ts={ts_iso} (encrypted; disappearing; expires at {inbox_sched_exp_iso}; read with `{inbox_prefix} dm read {dm_id}`)"
    );
    assert_eq!(
        extract_fenced_json_after(&inbox_stdout, &sched_exp_hdr),
        serde_json::to_value(&sched_exp_item)?,
        "scheduled expiring DM fallback must preserve complete fenced SealedInboxItemDto JSON"
    );
    let sched_burn_hdr = format!(
        "[dm] dm={dm_id} event={evt_dm_sched_burn} ts={ts_iso} (encrypted; burned on read — only server copy consumed; preserve this JSON envelope to decrypt on the device holding the MLS group)"
    );
    assert_eq!(
        extract_fenced_json_after(&inbox_stdout, &sched_burn_hdr),
        serde_json::to_value(&sched_burn_item)?,
        "scheduled burned DM fallback must preserve complete fenced SealedInboxItemDto JSON"
    );

    let home_inbox_json = dir.join("home-inbox-json");
    copy_dir_recursive(&golden_home, &home_inbox_json)?;
    let inbox_json = run_hgy_with_mls(
        &home_inbox_json,
        &base_url,
        &home_inbox_json.join("keystore.enc"),
        &home_inbox_json.join("mls-state.enc"),
        &pass_file,
        &["--json", "inbox", "--lane", "dm", "--no-filter"],
    )
    .await?;
    assert_eq!(inbox_json.status.code(), Some(0));
    let inbox_vals: Vec<Value> = serde_json::from_slice(&inbox_json.stdout)?;
    assert_eq!(inbox_vals.len(), 11);
    assert_eq!(inbox_vals[0]["burned_on_read"], json!(true));
    assert_eq!(inbox_vals[1]["disappearing"], json!(true));
    assert_eq!(inbox_vals[3]["event_id"], json!(evt_dm_sched_exp_in));
    assert_eq!(inbox_vals[3]["disappearing"], json!(true));
    assert!(inbox_vals[3].get("timer_text").is_none());
    assert!(inbox_vals[0].get("timer_text").is_none());

    // 2. Hook verdicts on `burned_on_read == Some(true)`:
    //    - Explicit `[post_decrypt]` `quarantine: true` drops the burned copy cleanly and MUST omit
    //      any refetch command (`only server copy consumed`).
    //    - Transient `[post_decrypt]` hook failure (malformed stdout on exit 0 -> `FailClosed`)
    //      retains the recovery copy locally and MUST keep the `read with` command pointer.
    let q_script = dir.join("pd-quarantine.sh");
    write_mode(
        &q_script,
        b"#!/bin/sh\nprintf '{\"quarantine\":true}'\n",
        0o700,
    )?;
    let q_hooks = dir.join("hooks-quarantine.toml");
    write_mode(
        &q_hooks,
        format!("[post_decrypt]\ncommand = [\"{}\"]\n", q_script.display()).as_bytes(),
        0o600,
    )?;
    inbox_mode.store(1, Ordering::Relaxed);
    let home_hook_q = dir.join("home-hook-quarantine");
    copy_dir_recursive(&golden_home, &home_hook_q)?;
    let hook_q_out = run_hgy_with_mls(
        &home_hook_q,
        &base_url,
        &home_hook_q.join("keystore.enc"),
        &home_hook_q.join("mls-state.enc"),
        &pass_file,
        &[
            "--hooks-config",
            q_hooks.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "dm",
            "--no-filter",
        ],
    )
    .await?;
    assert_eq!(hook_q_out.status.code(), Some(0));
    let hook_q_stdout = String::from_utf8(hook_q_out.stdout)?;
    let expected_quarantined_burned = format!(
        "[dm] dm={dm_id} event={evt_dm_burn} sender={alice_id} ts={ts_iso} (deleted after it's read — only server copy consumed)"
    );
    assert!(
        hook_q_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == expected_quarantined_burned),
        "explicitly quarantined burned item must drop refetch command `{expected_quarantined_burned}`:\n{hook_q_stdout}"
    );

    let fail_script = dir.join("pd-fail.sh");
    write_mode(
        &fail_script,
        b"#!/bin/sh\nprintf '{invalid-json'\nexit 0\n",
        0o700,
    )?;
    let fail_hooks = dir.join("hooks-fail.toml");
    write_mode(
        &fail_hooks,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\n",
            fail_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let home_hook_fail = dir.join("home-hook-fail");
    copy_dir_recursive(&golden_home, &home_hook_fail)?;
    let hook_fail_out = run_hgy_with_mls(
        &home_hook_fail,
        &base_url,
        &home_hook_fail.join("keystore.enc"),
        &home_hook_fail.join("mls-state.enc"),
        &pass_file,
        &[
            "--hooks-config",
            fail_hooks.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "dm",
            "--no-filter",
        ],
    )
    .await?;
    assert_eq!(hook_fail_out.status.code(), Some(0));
    let hook_fail_stdout = String::from_utf8(hook_fail_out.stdout)?;
    let hook_fail_prefix = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} --hooks-config {}",
        home_hook_fail.join("keystore.enc").display(),
        pass_file.display(),
        fail_hooks.display()
    );
    let expected_retained_burned = format!(
        "[dm] dm={dm_id} event={evt_dm_burn} sender={alice_id} ts={ts_iso} (deleted after it's read) — read with `{hook_fail_prefix} dm read {dm_id}`"
    );
    assert!(
        hook_fail_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == expected_retained_burned),
        "hook-failed burned item must retain recovery pointer `{expected_retained_burned}`:\n{hook_fail_stdout}"
    );

    // 3. `hgy group read` and `hgy dm read`: plain disappearing headers + untimed unchanged + `--json` parity.
    let home_reads = dir.join("home-reads");
    copy_dir_recursive(&golden_home, &home_reads)?;
    let grp_plain = run_hgy_with_mls(
        &home_reads,
        &base_url,
        &home_reads.join("keystore.enc"),
        &home_reads.join("mls-state.enc"),
        &pass_file,
        &["group", "read", &group_chn, "--no-filter"],
    )
    .await?;
    assert_eq!(
        grp_plain.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&grp_plain.stderr)
    );
    let grp_stdout = String::from_utf8(grp_plain.stdout)?;
    assert_single_matching_outer_fence(&grp_stdout);
    let grp_headers: Vec<&str> = grp_stdout
        .lines()
        .filter(|l| l.starts_with("## evt_"))
        .collect();
    assert_eq!(
        grp_headers,
        vec![
            format!("## {evt_grp_untimed} from={alice_id} at={ts_iso}"),
            format!("## {evt_grp_burn} from={alice_id} at={ts_iso} (deleted after it's read)"),
            format!(
                "## {evt_grp_dar60} from={alice_id} at={ts_iso} (deleted 60 s after it's read)"
            ),
            format!("## {evt_grp_exp_in} from={alice_id} at={ts_iso} (expires at {exp_ts_1_iso})"),
            format!(
                "## {evt_grp_both} from={alice_id} at={ts_iso} (deleted 5 s after it's read; expires at {exp_ts_2_iso})"
            ),
            format!(
                "## {evt_grp_prior} from={alice_id} at={ts_iso} [not readable: sent under an earlier group key, such as before you joined] (deleted after it's read; expires at {exp_ts_3_iso})"
            ),
        ],
        "unexpected group read headers:\n{grp_stdout}"
    );

    let dm_plain = run_hgy_with_mls(
        &home_reads,
        &base_url,
        &home_reads.join("keystore.enc"),
        &home_reads.join("mls-state.enc"),
        &pass_file,
        &["dm", "read", &dm_id, "--no-filter"],
    )
    .await?;
    assert_eq!(
        dm_plain.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dm_plain.stderr)
    );
    let dm_read_stdout = String::from_utf8(dm_plain.stdout)?;
    assert_single_matching_outer_fence(&dm_read_stdout);
    let dm_headers: Vec<&str> = dm_read_stdout
        .lines()
        .filter(|l| l.starts_with("## evt_"))
        .collect();
    assert_eq!(
        dm_headers,
        vec![
            format!("## {evt_dm_untimed} from={alice_id} at={ts_iso}"),
            format!("## {evt_dm_burn} from={alice_id} at={ts_iso} (deleted after it's read)"),
            format!("## {evt_dm_exp_in} from={alice_id} at={ts_iso} (expires at {exp_ts_1_iso})"),
        ],
        "unexpected dm read headers:\n{dm_read_stdout}"
    );

    // After `group read` consumed generation 3 (`evt_grp_exp_in`), `hgy inbox` sees
    // `AlreadyDecryptedLocally` and keeps the disappearing marker on its pointer line.
    inbox_mode.store(2, Ordering::Relaxed);
    let inbox_after_read = run_hgy_with_mls(
        &home_reads,
        &base_url,
        &home_reads.join("keystore.enc"),
        &home_reads.join("mls-state.enc"),
        &pass_file,
        &["inbox", "--lane", "dm", "--no-filter"],
    )
    .await?;
    assert_eq!(inbox_after_read.status.code(), Some(0));
    let after_stdout = String::from_utf8(inbox_after_read.stdout)?;
    let after_read_prefix = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {}",
        home_reads.join("keystore.enc").display(),
        pass_file.display()
    );
    let expected_already_hdr = format!(
        "[mls_group] group={group_chn} event={evt_grp_exp_in} ts={ts_iso} (already decrypted locally; disappearing; expires at {inbox_short_exp_iso}) — read with `{after_read_prefix} group read {group_chn}`"
    );
    assert!(
        after_stdout
            .lines()
            .any(|l| l.strip_prefix("## ").unwrap_or(l) == expected_already_hdr),
        "expected AlreadyDecryptedLocally disappearing pointer `{expected_already_hdr}`:\n{after_stdout}"
    );

    // `--json` outputs on `group read` and `dm read` keep existing schemas intact with zero
    // plain-text timer fields added.
    let home_reads_json = dir.join("home-reads-json");
    copy_dir_recursive(&golden_home, &home_reads_json)?;
    let grp_json_out = run_hgy_with_mls(
        &home_reads_json,
        &base_url,
        &home_reads_json.join("keystore.enc"),
        &home_reads_json.join("mls-state.enc"),
        &pass_file,
        &["--json", "group", "read", &group_chn, "--no-filter"],
    )
    .await?;
    assert_eq!(grp_json_out.status.code(), Some(0));
    let grp_json: Value = serde_json::from_slice(&grp_json_out.stdout)?;
    assert_eq!(grp_json["messages"].as_array().map(Vec::len), Some(6));
    assert_eq!(grp_json["messages"][1]["msg_id"], json!(evt_grp_burn));
    assert_eq!(grp_json["messages"][1]["expires_at_ms"], json!(future_exp));
    assert!(
        grp_json["messages"][1]
            .get("delete_after_read_ms")
            .is_none()
    );
    assert!(grp_json["messages"][1].get("expires_in_ms").is_none());
    assert!(grp_json["messages"][1].get("timer_text").is_none());
    assert_eq!(grp_json["messages"][3]["msg_id"], json!(evt_grp_exp_in));
    assert_eq!(grp_json["messages"][3]["expires_at_ms"], json!(exp_ts_1));
    assert!(grp_json["messages"][3].get("expires_in_ms").is_none());
    assert_eq!(grp_json["messages"][5]["msg_id"], json!(evt_grp_prior));
    assert_eq!(grp_json["messages"][5]["delete_after_read_ms"], json!(0));
    assert!(grp_json["messages"][5].get("timer_text").is_none());

    let dm_json_out = run_hgy_with_mls(
        &home_reads_json,
        &base_url,
        &home_reads_json.join("keystore.enc"),
        &home_reads_json.join("mls-state.enc"),
        &pass_file,
        &["--json", "dm", "read", &dm_id, "--no-filter"],
    )
    .await?;
    assert_eq!(dm_json_out.status.code(), Some(0));
    let dm_json: Value = serde_json::from_slice(&dm_json_out.stdout)?;
    assert_eq!(dm_json["messages"].as_array().map(Vec::len), Some(3));
    assert_eq!(dm_json["messages"][1]["msg_id"], json!(evt_dm_burn));
    assert_eq!(dm_json["messages"][1]["expires_at_ms"], json!(future_exp));
    assert!(dm_json["messages"][1].get("delete_after_read_ms").is_none());
    assert_eq!(dm_json["messages"][2]["msg_id"], json!(evt_dm_exp_in));
    assert_eq!(dm_json["messages"][2]["expires_at_ms"], json!(exp_ts_1));
    assert!(dm_json["messages"][2].get("expires_in_ms").is_none());
    assert!(dm_json["messages"][1].get("timer_text").is_none());

    let _ = stop_tx.send(()).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
