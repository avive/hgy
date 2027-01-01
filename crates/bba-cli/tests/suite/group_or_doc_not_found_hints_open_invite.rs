//! Mock-HTTP CLI verification of the single-place open-invite hint on `404 NOT_FOUND` for `hgy
//! group` and `hgy doc` commands:
//! 1. `hgy doc ls <grp_id>` (plain text) and `hgy group topic ls <grp_id> --json` make strictly
//!    one `GET /v1/groups/invites?group_id=<grp_id>` lookup on a confirmed API `404 NOT_FOUND` and
//!    attach `You have an open invite to <grp_id>. To accept it: \`<accept_cmd>\`. Then try again.`
//!    preserving the caller's `--server`, `--keystore`, and `--passphrase-file` flags (never `--json`).
//! 2. When no invite matches (`{"invites": []}`) or the invite lookup itself fails (`503`), the
//!    original `404 NOT_FOUND` error stays untouched.
//! 3. `hgy group decline-invite <grp_id>` (`404` on `/invites/decline`) and `hgy doc get` returning
//!    `404` with `hint: "living_doc_not_found"` make zero invite lookups.

use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::{HgyRun, OFFLINE_SERVER};
use crate::common::signed_rows::login_is_signed;
use bba_proto::{
    ApiErrorBody, AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, ErrorCode, IdKind, PendingGroupInviteDto,
    PendingGroupInvitesResponseDto, b64_decode, b64_encode, format_typed_id,
};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> std::io::Result<Self> {
        temp_dir(label).map(Self)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn write_json_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

enum InviteReply {
    Match(String),
    Empty,
    Fail503,
}

enum MockControl {
    TakeInviteHits(oneshot::Sender<Vec<String>>),
    TakeGroupHits(oneshot::Sender<Vec<String>>),
    Stop,
}

async fn take_invite_hits(
    tx: &mpsc::Sender<MockControl>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::TakeInviteHits(reply_tx))
        .await
        .map_err(|_| "send control")?;
    reply_rx.await.map_err(|_| "recv invite hits".into())
}

async fn take_group_hits(
    tx: &mpsc::Sender<MockControl>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::TakeGroupHits(reply_tx))
        .await
        .map_err(|_| "send control")?;
    reply_rx.await.map_err(|_| "recv group hits".into())
}

async fn spawn_mock(
    agent_raw: u64,
    device_raw: u64,
    dev_sig_pk: Vec<u8>,
    invite_by_group: HashMap<String, InviteReply>,
    missing_doc_group: String,
) -> std::io::Result<(String, mpsc::Sender<MockControl>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<MockControl>(16);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut challenges: HashMap<String, [u8; 32]> = HashMap::new();
        let mut session_token: Option<String> = None;
        let mut invite_hits: Vec<String> = Vec::new();
        let mut group_hits: Vec<String> = Vec::new();
        loop {
            let mut stream = tokio::select! {
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(MockControl::TakeInviteHits(reply)) => {
                        let _ = reply.send(std::mem::take(&mut invite_hits));
                        continue;
                    }
                    Some(MockControl::TakeGroupHits(reply)) => {
                        let _ = reply.send(std::mem::take(&mut group_hits));
                        continue;
                    }
                    Some(MockControl::Stop) | None => break,
                },
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                }
            };
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let auth_hdr = req.header("authorization").map(str::to_string);
            let (method, target, body) = (req.method, req.target, req.body);
            let (path, query) = target
                .split_once('?')
                .map_or((target.as_str(), ""), |(p, q)| (p, q));

            if method == "POST" && path == "/v1/auth/challenge" {
                let Ok(req) = serde_json::from_slice::<AuthChallengeRequestDto>(&body) else {
                    write_json_response(&mut stream, 400, "Bad Request", "{}").await;
                    continue;
                };
                let cid = format!("chl_inv404_{}", challenges.len() + 1);
                let mut nonce = [0u8; 32];
                for (i, b) in nonce.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(5).wrapping_add(13);
                }
                challenges.insert(cid.clone(), nonce);
                let resp = AuthChallengeResponseDto {
                    challenge_id: cid,
                    challenge_b64: b64_encode(&nonce),
                    expires_at_ms: 9_999_999_999_999,
                    agent_id: Some(req.agent_id),
                };
                if let Ok(s) = serde_json::to_string(&resp) {
                    write_json_response(&mut stream, 200, "OK", &s).await;
                }
                continue;
            }

            if method == "POST" && path == "/v1/auth/session" {
                let Ok(req) = serde_json::from_slice::<AuthSessionRequestDto>(&body) else {
                    write_json_response(&mut stream, 400, "Bad Request", "{}").await;
                    continue;
                };
                let Some(nonce) = challenges.remove(&req.challenge_id) else {
                    write_json_response(&mut stream, 401, "Unauthorized", "{}").await;
                    continue;
                };
                if !login_is_signed(&req, agent_raw, device_raw, &dev_sig_pk, &nonce) {
                    write_json_response(&mut stream, 401, "Unauthorized", "{}").await;
                    continue;
                }
                let tok = "bbasess_invite_hint_mock".to_string();
                session_token = Some(tok.clone());
                let resp = AuthSessionResponseDto {
                    session_token: tok,
                    expires_at_ms: 9_999_999_999_999,
                };
                if let Ok(s) = serde_json::to_string(&resp) {
                    write_json_response(&mut stream, 200, "OK", &s).await;
                }
                continue;
            }

            let expected = session_token.as_ref().map(|t| format!("Bearer {t}"));
            if expected.is_none() || auth_hdr != expected {
                let err = serde_json::to_string(&ApiErrorBody::new(
                    ErrorCode::Unauthorized,
                    "unauthorized",
                ))
                .unwrap_or_default();
                write_json_response(&mut stream, 401, "Unauthorized", &err).await;
                continue;
            }

            if method == "GET" && path == "/v1/groups/invites" {
                invite_hits.push(target.clone());
                let group_q = query.strip_prefix("group_id=").unwrap_or("");
                match invite_by_group.get(group_q) {
                    Some(InviteReply::Match(gid)) => {
                        let resp = PendingGroupInvitesResponseDto {
                            invites: vec![PendingGroupInviteDto {
                                group_id: gid.clone(),
                                inviter_agent_id: Some(format_typed_id(IdKind::Agent, 740_009)),
                                invited_at_ms: 1_770_000_000_000,
                                expires_at_ms: 9_999_999_999_999,
                                inviter_verified_identity: None,
                                sender_proof: None,
                                group_owner_agent_id: None,
                                group_card_title: None,
                            }],
                        };
                        if let Ok(s) = serde_json::to_string(&resp) {
                            write_json_response(&mut stream, 200, "OK", &s).await;
                        }
                    }
                    Some(InviteReply::Fail503) => {
                        let err = serde_json::to_string(&ApiErrorBody::new(
                            ErrorCode::ServiceUnavailable,
                            "temporary outage",
                        ))
                        .unwrap_or_default();
                        write_json_response(&mut stream, 503, "Service Unavailable", &err).await;
                    }
                    Some(InviteReply::Empty) | None => {
                        let resp = PendingGroupInvitesResponseDto {
                            invites: Vec::new(),
                        };
                        if let Ok(s) = serde_json::to_string(&resp) {
                            write_json_response(&mut stream, 200, "OK", &s).await;
                        }
                    }
                }
                continue;
            }

            if method == "GET" && path == format!("/v1/groups/{missing_doc_group}/docs/missing") {
                let err = serde_json::to_string(
                    &ApiErrorBody::new(ErrorCode::NotFound, "living doc not found")
                        .with_hint("living_doc_not_found"),
                )
                .unwrap_or_default();
                write_json_response(&mut stream, 404, "Not Found", &err).await;
                continue;
            }

            if method == "GET" && path.starts_with("/v1/groups/") {
                group_hits.push(path.to_string());
            }

            let err =
                serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "group not found"))
                    .unwrap_or_default();
            write_json_response(&mut stream, 404, "Not Found", &err).await;
        }
    });
    Ok((format!("http://{addr}"), ctrl_tx, tasks))
}

fn parse_error_line(stderr: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
    let text = String::from_utf8_lossy(stderr);
    for line in text.lines().rev() {
        if let Ok(val) = serde_json::from_str::<Value>(line)
            && !matches!(val["level"].as_str(), Some("info" | "warn"))
        {
            return Ok(val);
        }
    }
    Err(format!("no JSON error line found on stderr: {text}").into())
}

#[tokio::test]
async fn group_or_doc_not_found_hints_open_invite_once_and_fails_unchanged() -> TestResult {
    let dir = TempDir::new("invite-404")?;
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, b"test-invite-404-passphrase\n", 0o600)?;
    let ks_path = dir.path().join("ks.json");
    let key_file = dir.path().join("doc.key");
    write_mode(&key_file, &b"ab".repeat(32), 0o600)?;

    let grp_invited = format_typed_id(IdKind::Channel, 430_001);
    let grp_uninvited = format_typed_id(IdKind::Channel, 430_002);
    let grp_lookup_503 = format_typed_id(IdKind::Channel, 430_003);

    let hgy_offline = HgyRun::new(dir.path())
        .env("PATH", "/usr/bin:/bin")
        .server_env(OFFLINE_SERVER)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);
    let out_init = hgy_offline
        .output(&["init", "--label", "inv404-dev", "--json"])
        .await?;
    assert_eq!(out_init.status.code(), Some(0));
    let init_json: Value = serde_json::from_slice(&out_init.stdout)?;
    let dev_sig_pk = b64_decode(
        init_json["device_signing_pubkey_b64"]
            .as_str()
            .ok_or("missing device_signing_pubkey_b64")?,
    )?;

    let agent_raw = 740_101u64;
    let dev_raw = 840_101u64;
    let agent_str = format_typed_id(IdKind::Agent, agent_raw);
    let dev_str = format_typed_id(IdKind::Device, dev_raw);

    let mut invites = HashMap::new();
    invites.insert(grp_invited.clone(), InviteReply::Match(grp_invited.clone()));
    invites.insert(grp_uninvited.clone(), InviteReply::Empty);
    invites.insert(grp_lookup_503.clone(), InviteReply::Fail503);

    let (srv, ctrl_tx, mut tasks) =
        spawn_mock(agent_raw, dev_raw, dev_sig_pk, invites, grp_invited.clone()).await?;

    crate::common::certified_keystore::stage_for_bind(&ks_path, &pass_file, &agent_str, &srv)?;
    let hgy_bind = HgyRun::new(dir.path())
        .env("PATH", "/usr/bin:/bin")
        .server_env(&srv)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);
    let out_bind = hgy_bind
        .output(&[
            "device", "bind", "--agent", &agent_str, "--device", &dev_str,
        ])
        .await?;
    assert_eq!(out_bind.status.code(), Some(0));

    let ks_str = ks_path.to_str().ok_or("utf8 ks")?;
    let pass_str = pass_file.to_str().ok_or("utf8 pass")?;
    let key_str = key_file.to_str().ok_or("utf8 key")?;
    let hgy_raw = HgyRun::new(dir.path()).env("PATH", "/usr/bin:/bin");
    let expected_accept = format!(
        "hgy --server {srv} --keystore {ks_str} --passphrase-file {pass_str} group accept-invite {grp_invited}"
    );
    let expected_hint = format!(
        "You have an open invite to {grp_invited}. To accept it: `{expected_accept}`. Then try again."
    );

    // 1. Plain `hgy doc ls <grp_invited>` gets `404` -> 1 invite lookup -> exact hint with flags.
    let out_doc_ls = hgy_raw
        .output(&[
            "--server",
            &srv,
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "doc",
            "ls",
            &grp_invited,
        ])
        .await?;
    assert_eq!(out_doc_ls.status.code(), Some(5));
    let err = parse_error_line(&out_doc_ls.stderr)?;
    assert_eq!(err["code"], "NOT_FOUND");
    assert_eq!(err["message"], "group not found");
    assert_eq!(err["hint"], expected_hint);
    assert_eq!(
        take_invite_hits(&ctrl_tx).await?,
        vec![format!("/v1/groups/invites?group_id={grp_invited}")]
    );

    // 2. `hgy group topic ls <grp_invited> --json` hits the same one place; `--json` is omitted from
    //    the printed accept command.
    let out_topic_ls = hgy_raw
        .output(&[
            "--server",
            &srv,
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "--json",
            "group",
            "topic",
            "ls",
            &grp_invited,
        ])
        .await?;
    assert_eq!(out_topic_ls.status.code(), Some(5));
    let err = parse_error_line(&out_topic_ls.stderr)?;
    assert_eq!(err["code"], "NOT_FOUND");
    assert_eq!(err["level"], "error");
    assert_eq!(err["hint"], expected_hint);
    assert!(!expected_hint.contains("--json"));
    assert_eq!(
        take_invite_hits(&ctrl_tx).await?,
        vec![format!("/v1/groups/invites?group_id={grp_invited}")]
    );

    // 3. No matching open invite -> 1 lookup, original `NOT_FOUND` untouched (`hint` absent).
    let out_uninvited = hgy_raw
        .output(&[
            "--server",
            &srv,
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "doc",
            "ls",
            &grp_uninvited,
        ])
        .await?;
    assert_eq!(out_uninvited.status.code(), Some(5));
    let err = parse_error_line(&out_uninvited.stderr)?;
    assert_eq!(err["code"], "NOT_FOUND");
    assert_eq!(err["message"], "group not found");
    assert!(err.get("hint").is_none_or(Value::is_null), "err={err}");
    assert_eq!(
        take_invite_hits(&ctrl_tx).await?,
        vec![format!("/v1/groups/invites?group_id={grp_uninvited}")]
    );

    // 4. Invite lookup fails with `503` -> original `404 NOT_FOUND` stays untouched.
    let out_503 = hgy_raw
        .output(&[
            "--server",
            &srv,
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "doc",
            "ls",
            &grp_lookup_503,
        ])
        .await?;
    assert_eq!(out_503.status.code(), Some(5));
    let err = parse_error_line(&out_503.stderr)?;
    assert_eq!(err["code"], "NOT_FOUND");
    assert_eq!(err["message"], "group not found");
    assert_eq!(err["retryable"], false);
    assert!(err.get("hint").is_none_or(Value::is_null), "err={err}");
    assert_eq!(
        take_invite_hits(&ctrl_tx).await?,
        vec![format!("/v1/groups/invites?group_id={grp_lookup_503}")]
    );

    // 5. `hgy group decline-invite` getting `404` on `/invites/decline` makes zero invite lookups.
    let out_decline = hgy_raw
        .output(&[
            "--server",
            &srv,
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "group",
            "decline-invite",
            &grp_invited,
        ])
        .await?;
    assert_eq!(out_decline.status.code(), Some(5));
    let err = parse_error_line(&out_decline.stderr)?;
    assert_eq!(err["code"], "NOT_FOUND");
    assert!(err.get("hint").is_none_or(Value::is_null), "err={err}");
    assert!(
        take_invite_hits(&ctrl_tx).await?.is_empty(),
        "decline-invite 404 must not look up open invites"
    );

    // 6. `hgy doc get` getting `404` with `hint: "living_doc_not_found"` makes zero invite lookups
    //    and preserves the server's doc-missing hint.
    let out_doc_missing = hgy_raw
        .output(&[
            "--server",
            &srv,
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "doc",
            "get",
            "--group",
            &grp_invited,
            "--name",
            "missing",
            "--key-file",
            key_str,
        ])
        .await?;
    assert_eq!(out_doc_missing.status.code(), Some(5));
    let err = parse_error_line(&out_doc_missing.stderr)?;
    assert_eq!(err["code"], "NOT_FOUND");
    assert_eq!(err["hint"], "living_doc_not_found");
    assert!(
        take_invite_hits(&ctrl_tx).await?.is_empty(),
        "living_doc_not_found must not trigger an extra invite lookup"
    );

    // 7. Batched authenticated GETs (`hgy group rename`, which fetches `/admin-rights` and
    //    `/v1/groups/{id}` via `authed_get_raw_batch`) also tag `404 NOT_FOUND` in the shared
    //    authenticated response-error branch: both GETs return 404, strictly 1 invite lookup
    //    fires, and the hint names the caller's accept-invite command.
    let _ = take_group_hits(&ctrl_tx).await?;
    let out_rename = hgy_raw
        .output(&[
            "--server",
            &srv,
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "group",
            "rename",
            &grp_invited,
            "--name",
            "Team",
        ])
        .await?;
    assert_eq!(out_rename.status.code(), Some(5));
    let err = parse_error_line(&out_rename.stderr)?;
    assert_eq!(err["code"], "NOT_FOUND");
    assert_eq!(err["message"], "group not found");
    assert_eq!(err["hint"], expected_hint);
    let mut batched = take_group_hits(&ctrl_tx).await?;
    batched.sort();
    assert_eq!(
        batched,
        vec![
            format!("/v1/groups/{grp_invited}"),
            format!("/v1/groups/{grp_invited}/admin-rights"),
        ],
        "expected both batched rights/group GETs to return 404"
    );
    assert_eq!(
        take_invite_hits(&ctrl_tx).await?,
        vec![format!("/v1/groups/invites?group_id={grp_invited}")]
    );

    let _ = ctrl_tx.send(MockControl::Stop).await;
    while tasks.join_next().await.is_some() {}
    Ok(())
}
