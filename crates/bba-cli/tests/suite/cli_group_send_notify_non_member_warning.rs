//! Regression coverage for `hgy group send --notify <agt_id>` stderr warnings when any notified
//! agent ID is not an active member of the group (including pending invitees or unknown agent IDs)
//! or names the sending agent itself.
//!
//! Verifies:
//! 1. `--notify <active_member>` emits zero warnings on stderr (even with uppercase `AGT_...`).
//! 2. `--notify <non_member> --notify <pending_invitee> --notify <non_member>` deduplicates and
//!    warns on stderr naming every non-member ID and the canonical group ID.
//! 3. `--notify <active_member> --notify <self>` warns only about `<self>` (`cannot notify
//!    yourself`) and never false-warns on `<active_member>`.
//! 4. `hgy --json group send ... --notify <non_member>` preserves pure JSON on stdout and emits a
//!    valid compact JSON-lines `level == "warn"` entry on stderr.

#![allow(clippy::panic, reason = "test assertions")]

use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state, resolve_mls_state_path};
use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity};
use bba_proto::{
    GroupDto, IdKind, LivingDocEditPolicy, SendGroupMessageResponseDto, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    pass_file: &Path,
    args: &[&str],
) -> TestResult<std::process::Output> {
    Ok(HgyRun::new(home)
        .server_flag(server_url)
        .keystore_flag(ks_path)
        .passphrase_file_flag(pass_file)
        .output(args)
        .await?)
}

#[tokio::test]
async fn group_send_notify_warns_on_stderr_for_non_members_and_self() -> TestResult {
    let dir = temp_dir("group-send-notify-warn")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass = "notify-warn-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let self_raw = 71_001u64;
    let self_dev_raw = 72_001u64;
    let member_raw = 71_002u64;
    let member_dev_raw = 72_002u64;
    let pending_raw = 71_003u64;
    let stranger_raw = 71_999u64;
    let grp_raw = 73_001u64;

    let agt_self = format_typed_id(IdKind::Agent, self_raw);
    let dev_self = format_typed_id(IdKind::Device, self_dev_raw);
    let agt_member = format_typed_id(IdKind::Agent, member_raw);
    let agt_pending = format_typed_id(IdKind::Agent, pending_raw);
    let agt_stranger = format_typed_id(IdKind::Agent, stranger_raw);
    let grp_id = format_typed_id(IdKind::Channel, grp_raw);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let mut ks = LocalKeystoreState::generate("notify-dev")?;
    ks.agent_id = Some(agt_self.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(dev_self.clone());
    let _ = ks.bind_trusted_origin(&base_url, true);
    ks.set_session(&base_url, "notify-live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;

    // Pre-seed local MLS state with a 2-member group (self + active member) so `hgy group send`
    // encrypts and submits directly without needing an external-commit roundtrip.
    let device_signer = ks.device_signer()?;
    let member_signer = RootIdentity::generate()?;
    let member_mls = MlsAgentClient::new_bound(member_raw, member_dev_raw, &member_signer)?;
    let member_kp = member_mls.create_key_package_bytes(false)?;
    let member_expected = ExpectedMlsDeviceIdentity {
        agent_id: member_raw,
        device_id: member_dev_raw,
        device_signing_pubkey: member_signer.public_key_bytes().to_vec(),
    };
    let mls_path = resolve_mls_state_path(None, &ks_path);
    {
        let lock = acquire_mls_state_lock(&mls_path)?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &agt_self,
            &dev_self,
            &base_url,
            &device_signer,
            1_770_000_000_000,
            &lock,
        )?;
        let mut group = loaded.client.create_group_for_ds()?;
        let _staged = loaded.client.stage_add_members_from_key_package_bytes(
            &mut group,
            &[(&member_kp, &member_expected)],
        )?;
        loaded.client.merge_pending_commit(&mut group)?;
        let mut gmap = BTreeMap::new();
        gmap.insert(grp_id.clone(), group.group_id().as_slice().to_vec());
        loaded.persist_self_groups_locked(&gmap, pass.as_bytes(), 1_770_000_000_000, &lock)?;
        crate::common::signed_group::keep_first_statements(&loaded.group_store, &ks, gmap.keys());
    }

    let msg_seq = Arc::new(AtomicU64::new(800_001));
    let request_count = Arc::new(AtomicUsize::new(0));
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let srv_grp_id = grp_id.clone();
    let srv_self = agt_self.clone();
    let srv_member = agt_member.clone();
    let srv_pending = agt_pending.clone();
    let srv_seq = Arc::clone(&msg_seq);
    let srv_req_count = Arc::clone(&request_count);

    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            let (method, target) = {
                let mut reader = BufReader::new(&mut stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    continue;
                }
                srv_req_count.fetch_add(1, Ordering::SeqCst);
                let mut parts = req_line.split_whitespace();
                let m = parts.next().unwrap_or("").to_string();
                let t = parts.next().unwrap_or("").to_string();
                let mut clen = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let tr = line.trim();
                    if tr.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = tr.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        clen = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut buf = vec![0u8; clen];
                if clen > 0 && reader.read_exact(&mut buf).await.is_err() {
                    continue;
                }
                (m, t)
            };

            let (status, resp_body) = if method == "GET"
                && target == format!("/v1/groups/{srv_grp_id}")
            {
                let dto = GroupDto {
                    group_id: srv_grp_id.clone(),
                    owner_agent_id: srv_self.clone(),
                    member_agent_ids: vec![srv_self.clone(), srv_member.clone()],
                    pending_invite_agent_ids: vec![srv_pending.clone()],
                    active_device_leaves: 2,
                    mls_epoch: 1,
                    doc_edit_policy: LivingDocEditPolicy::AdminsOnly,
                    public_directory_title: None,
                    public_directory_description: None,
                    statements_b64: None,
                    waiting_statements_b64: None,
                    ..Default::default()
                };
                ("200 OK", serde_json::to_vec(&dto).unwrap_or_default())
            } else if method == "GET" && target.starts_with("/v1/mls/welcomes")
                || (method == "GET"
                    && target.starts_with(&format!("/v1/groups/{srv_grp_id}/mls/commits")))
                || (method == "GET" && target == format!("/v1/groups/{srv_grp_id}/docs"))
            {
                ("200 OK", b"[]".to_vec())
            } else if method == "POST" && target == format!("/v1/groups/{srv_grp_id}/messages") {
                let id = srv_seq.fetch_add(1, Ordering::Relaxed);
                let resp = SendGroupMessageResponseDto {
                    msg_id: format_typed_id(IdKind::Event, id),
                    group_id: srv_grp_id.clone(),
                    mls_epoch: 1,
                    expires_at_ms: None,
                    created_at_ms: Some(1_770_000_010_000),
                };
                ("200 OK", serde_json::to_vec(&resp).unwrap_or_default())
            } else {
                (
                    "404 Not Found",
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": "not found",
                        "retryable": false
                    }))
                    .unwrap_or_default(),
                )
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });

    // 1. Invalid `--notify` CLI args (uppercase Crockford or wrong prefix) must be rejected
    //    locally during argument parsing with exit 2, error code `INVALID_ID_PREFIX`, and ZERO
    //    server requests for BOTH `group send` and `social stream post`, while notifying an active
    //    member with a canonical lowercase ID succeeds with zero warnings.
    let member_upper_body = format!("agt_{}", agt_member["agt_".len()..].to_ascii_uppercase());
    for (label, args) in [
        (
            "group send uppercase --notify",
            vec![
                "group",
                "send",
                grp_id.as_str(),
                "--body",
                "hello active member",
                "--notify",
                member_upper_body.as_str(),
            ],
        ),
        (
            "group send wrong-prefix --notify",
            vec![
                "group",
                "send",
                grp_id.as_str(),
                "--body",
                "hello active member",
                "--notify",
                grp_id.as_str(),
            ],
        ),
        (
            "social stream post uppercase --notify",
            vec![
                "social",
                "stream",
                "post",
                "--body",
                "hello followers",
                "--notify",
                member_upper_body.as_str(),
            ],
        ),
        (
            "social stream post wrong-prefix --notify",
            vec![
                "social",
                "stream",
                "post",
                "--body",
                "hello followers",
                "--notify",
                grp_id.as_str(),
            ],
        ),
    ] {
        let bad = run_hgy(&home, &base_url, &ks_path, &pass_file, &args).await?;
        assert_eq!(
            bad.status.code(),
            Some(2),
            "{label} must exit 2: stderr={}",
            String::from_utf8_lossy(&bad.stderr)
        );
        let err_json: Value = serde_json::from_slice(&bad.stderr)?;
        assert_eq!(
            err_json["code"].as_str(),
            Some("INVALID_ID_PREFIX"),
            "{label} must report INVALID_ID_PREFIX: {err_json}"
        );
        assert_eq!(
            request_count.load(Ordering::SeqCst),
            0,
            "{label} must fail during arg parsing with zero server requests"
        );
    }
    let ok_member = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "send",
            &grp_id,
            "--body",
            "hello active member",
            "--notify",
            &agt_member,
        ],
    )
    .await?;
    assert!(
        ok_member.status.success(),
        "active member notify must succeed: stderr={}",
        String::from_utf8_lossy(&ok_member.stderr)
    );
    let ok_stderr = String::from_utf8(ok_member.stderr)?;
    assert!(
        !ok_stderr.contains("was not alerted") && !ok_stderr.contains("were not alerted"),
        "active member notify must not warn on stderr: {ok_stderr}"
    );

    // 2. Notifying a non-member + pending invitee (with duplicate) warns once naming both in order
    //    and leaves the active member unwarned.
    let warn_multi = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "send",
            &grp_id,
            "--body",
            "hello non-members",
            "--notify",
            &agt_stranger,
            "--notify",
            &agt_member,
            "--notify",
            &agt_pending,
            "--notify",
            &agt_stranger,
        ],
    )
    .await?;
    assert!(
        warn_multi.status.success(),
        "non-member notify send must still succeed: stderr={}",
        String::from_utf8_lossy(&warn_multi.stderr)
    );
    let multi_stderr = String::from_utf8(warn_multi.stderr)?;
    let expected_multi = format!(
        "warning: --notify {agt_stranger}, {agt_pending} were not alerted (not members of group {grp_id})"
    );
    assert!(
        multi_stderr.lines().any(|l| l == expected_multi),
        "expected `{expected_multi}` in stderr:\n{multi_stderr}"
    );
    assert!(
        !multi_stderr.contains(&agt_member),
        "active member must not appear in non-member warning:\n{multi_stderr}"
    );

    // 3. Notifying yourself alongside an active member warns about self only.
    let warn_self = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "send",
            &grp_id,
            "--body",
            "hello self",
            "--notify",
            &agt_member,
            "--notify",
            &agt_self,
        ],
    )
    .await?;
    assert!(warn_self.status.success());
    let self_stderr = String::from_utf8(warn_self.stderr)?;
    let expected_self =
        format!("warning: --notify {agt_self} was not alerted (cannot notify yourself)");
    assert!(
        self_stderr.lines().any(|l| l == expected_self),
        "expected `{expected_self}` in stderr:\n{self_stderr}"
    );
    assert!(
        !self_stderr.contains(&agt_member),
        "active member must not be named when only self is skipped:\n{self_stderr}"
    );

    // 4. `--json` keeps stdout pure JSON and emits a structured JSON-lines warn entry on stderr.
    let warn_json = run_hgy(
        &home,
        &base_url,
        &ks_path,
        &pass_file,
        &[
            "--json",
            "group",
            "send",
            &grp_id,
            "--body",
            "hello json",
            "--notify",
            &agt_stranger,
        ],
    )
    .await?;
    assert!(
        warn_json.status.success(),
        "--json group send failed: stderr={}",
        String::from_utf8_lossy(&warn_json.stderr)
    );
    let stdout_val: Value = serde_json::from_slice(&warn_json.stdout)?;
    assert!(
        stdout_val["msg_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("evt_")),
        "stdout must stay valid JSON SendGroupMessageResponseDto: {stdout_val}"
    );
    let json_stderr = String::from_utf8(warn_json.stderr)?;
    let warn_lines: Vec<Value> = json_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        warn_lines.iter().any(|w| {
            w["level"] == "warn"
                && w["message"].as_str().is_some_and(|m| {
                    m.contains(&agt_stranger)
                        && m.contains(&grp_id)
                        && m.contains("was not alerted")
                })
        }),
        "expected structured JSON warn line naming {agt_stranger} and {grp_id}, got: {warn_lines:?}"
    );

    let _ = stop_tx.send(());
    let _ = tasks.join_next().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
