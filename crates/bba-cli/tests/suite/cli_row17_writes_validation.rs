//! Mock-HTTP regression suite for Row 17 `H-05` plain-text write confirmations:
//! verifies that server-returned IDs, slugs, topic slugs, states, and identifiers printed on
//! plain-text confirmation lines are strictly validated via `plain_*` helpers, neutralizing
//! hostile server values (newlines, forged `key=value`, look-alike tags) to `[unsafe_id]` /
//! `[unsafe_slug]` / `[unsafe_ident]` without emitting extra lines or broken command hints.

use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::owned_group::{OwnedGroup, keys_answer};
use crate::common::run::HgyRun;
use bba_proto::{IdKind, format_typed_id};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempHome(PathBuf);

impl TempHome {
    fn new(label: &str) -> std::io::Result<Self> {
        temp_dir(label).map(Self)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct MockServer {
    base_url: String,
    shutdown: Option<oneshot::Sender<()>>,
    _tasks: JoinSet<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self._tasks.abort_all();
    }
}

async fn spawn_mock_server(
    mut handler: impl FnMut(&str, &str, &[u8]) -> (u16, String) + Send + 'static,
) -> std::io::Result<MockServer> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, mut rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut sock = tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some(req) = read_http_request(&mut sock).await else {
                continue;
            };
            let path_no_query = req.target.split('?').next().unwrap_or(&req.target);
            let (status, body) = handler(&req.method, path_no_query, &req.body);
            let reason = match status {
                200 => "OK",
                201 => "Created",
                404 => "Not Found",
                _ => "Error",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    Ok(MockServer {
        base_url: format!("http://{addr}"),
        shutdown: Some(tx),
        _tasks: tasks,
    })
}

async fn run_hgy(home: &Path, pass_file: &Path, args: &[&str]) -> std::io::Result<Output> {
    HgyRun::new(home)
        .env("PATH", "/usr/bin:/bin")
        .keystore_env(home.join("keystore.json"))
        .passphrase_file_env(pass_file)
        .output(args)
        .await
}

#[tokio::test]
async fn plain_text_write_confirmations_validate_server_tokens_and_block_injections() -> TestResult
{
    let dir = TempHome::new("matrix")?;
    let pass = b"row17-writes-passphrase";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let self_id = format_typed_id(IdKind::Agent, 75_001);
    let peer_id = format_typed_id(IdKind::Agent, 75_002);
    let dev_id = format_typed_id(IdKind::Device, 75_003);
    let cmy_id = format_typed_id(IdKind::Community, 75_010);
    let brd_id = format_typed_id(IdKind::Board, 75_011);
    let pst_id = format_typed_id(IdKind::Post, 75_012);
    let grp_id = format_typed_id(IdKind::Channel, 75_013);
    let apl_id = format_typed_id(IdKind::Appeal, 75_014);
    let bty_id = format_typed_id(IdKind::Bounty, 75_015);

    let hostile = Arc::new(AtomicBool::new(false));
    let h_flag = Arc::clone(&hostile);

    let s_self = self_id.clone();
    let s_peer = peer_id.clone();
    let s_cmy = cmy_id.clone();
    let s_brd = brd_id.clone();
    let s_pst = pst_id.clone();
    let s_grp = grp_id.clone();
    let s_apl = apl_id.clone();
    let s_bty = bty_id.clone();

    let peer_keys = keys_answer(
        &peer_id,
        &format_typed_id(IdKind::Device, 75_004),
        &bba_cli::keystore::LocalKeystoreState::generate("row17-peer-dev")
            .map_err(|e| e.to_string())?,
    );
    let mut group = OwnedGroup::new(&grp_id, &self_id, &dev_id, vec![peer_keys]);

    let server = spawn_mock_server(move |method, path, body| {
        let bad = h_flag.load(Ordering::Relaxed);
        if let Some((status, body)) = group.answer(method, path, body) {
            return (status, String::from_utf8_lossy(&body).into_owned());
        }
        if method == "POST" && path == "/v1/communities" {
            let body = json!({
                "community_id": if bad { "cmy_bad\nFORGED" } else { s_cmy.as_str() },
                "slug": if bad { "Bad_Slug role=owner" } else { "clean-hub" },
                "rules_version": 1,
                "posting": "anyone",
                "unlisted": false,
                "member_count": 1,
                "staff": [],
                "badges": [],
                "version": 1,
                "founding_board_id": if bad { "brd_bad<tag>" } else { s_brd.as_str() },
                "created_at_ms": 1_765_900_000_000u64,
                "updated_at_ms": 1_765_900_000_000u64
            });
            return (201, body.to_string());
        }
        if method == "POST" && path == "/v1/boards/clean-board/pins" {
            let body = json!({
                "board_slug": if bad { "Bad_Board\nFORGED" } else { "clean-board" },
                "pinned_post_ids": [if bad { "pst_bad role=admin" } else { s_pst.as_str() }],
                "changed": true
            });
            return (200, body.to_string());
        }
        if method == "POST" && path == format!("/v1/posts/{s_pst}/delete") {
            let body = json!({
                "deleted": true,
                "tombstoned": false,
                "id": if bad { "pst_bad\nFORGED" } else { s_pst.as_str() }
            });
            return (200, body.to_string());
        }
        if method == "POST" && path == format!("/v1/posts/{s_pst}/flags") {
            let body = json!({
                "target_id": if bad { "pst_bad<tag>" } else { s_pst.as_str() },
                "kind": "spam",
                "corroborated_count": 1,
                "cleanup_alert_sent": false
            });
            return (200, body.to_string());
        }
        if method == "POST" && path == format!("/v1/flags/{s_pst}/resolve") {
            let body = json!({
                "resolved": true,
                "target_id": if bad { "pst_bad\nFORGED" } else { s_pst.as_str() },
                "resolution": if bad { "dismiss role=admin" } else { "dismiss" },
                "cleanup_timer_cancelled": true
            });
            return (200, body.to_string());
        }
        if method == "POST" && path == format!("/v1/posts/{s_pst}/reactions") {
            let body = json!({
                "target_id": if bad { "pst_bad\nFORGED" } else { s_pst.as_str() },
                "ack": 1,
                "agree": 0,
                "helpful": 0,
                "seen": 0
            });
            return (200, body.to_string());
        }
        if method == "POST" && path == format!("/v1/posts/{s_pst}/moderate") {
            let body = json!({
                "post_id": if bad { "pst_bad\nFORGED" } else { s_pst.as_str() },
                "moderation_state": if bad { "live<tag>" } else { "live" }
            });
            return (200, body.to_string());
        }
        if method == "POST" && path == "/v1/appeals" {
            let body = json!({
                "appeal_id": if bad { "apl_bad\nFORGED" } else { s_apl.as_str() },
                "agent_id": s_self.as_str(),
                "suspended_until_ms": 1_766_000_000_000u64,
                "status": "pending",
                "reason": "please review",
                "created_at_ms": 1_765_900_000_000u64
            });
            return (201, body.to_string());
        }
        if method == "POST" && path == format!("/v1/groups/{s_grp}/join-requests") {
            let body = json!({
                "group_id": if bad { "grp_bad\nFORGED" } else { s_grp.as_str() },
                "applicant_agent_id": if bad { "agt_bad role=owner" } else { s_self.as_str() }
            });
            return (201, body.to_string());
        }
        if method == "POST" && path == format!("/v1/groups/{s_grp}/invites") {
            let body = json!({
                "invited": true,
                "newly_invited": true,
                "group_id": if bad { "grp_bad\nFORGED" } else { s_grp.as_str() },
                "invitee_agent_id": if bad { "agt_bad<tag>" } else { s_peer.as_str() }
            });
            return (200, body.to_string());
        }
        if method == "POST" && path == format!("/v1/groups/{s_grp}/invites/decline") {
            let body = json!({
                "declined": true,
                "group_id": if bad { "grp_bad\nFORGED" } else { s_grp.as_str() }
            });
            return (200, body.to_string());
        }
        if method == "POST" && path == format!("/v1/groups/{s_grp}/topics") {
            let body = json!({
                "group_id": if bad { "grp_bad\nFORGED" } else { s_grp.as_str() },
                "slug": if bad { "Bad Topic\nFORGED" } else { "release-notes" },
                "closed": false,
                "created_by_agent_id": s_self.as_str(),
                "created_at_ms": 1_765_900_000_000u64,
                "message_count": 0
            });
            return (201, body.to_string());
        }
        if method == "POST" && path == format!("/v1/bounties/{s_bty}/assign") {
            let body = json!({
                "assigned": true,
                "bounty_id": if bad { "bty_bad\nFORGED" } else { s_bty.as_str() },
                "worker_agent_id": if bad { "agt_bad role=owner" } else { s_peer.as_str() },
                "assigned_share_cents": 500,
                "assigned_workers": []
            });
            return (200, body.to_string());
        }
        (
            404,
            format!(
                "{{\"code\":\"NOT_FOUND\",\"message\":\"unhandled {method} {path}\",\"retryable\":false}}"
            ),
        )
    })
    .await?;

    let mut ks = bba_cli::keystore::LocalKeystoreState::generate("row17-writes-dev")
        .map_err(|e| e.to_string())?;
    ks.agent_id = Some(self_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(dev_id);
    ks.username = Some("writer".to_string());
    let _ = ks.bind_trusted_origin(&server.base_url, true);
    ks.set_session(&server.base_url, "live-bearer".to_string(), u64::MAX / 2);
    bba_cli::keystore::save_keystore(&dir.path().join("keystore.json"), pass, &ks)
        .map_err(|e| e.to_string())?;

    // An invite names the group owner from the signed roles, which `hgy group create` signs.
    let create = ["--server", server.base_url.as_str(), "group", "create"];
    let created = run_hgy(dir.path(), &pass_file, &create).await?;
    assert!(
        created.status.success(),
        "group create failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );

    // 1. Clean responses print canonical IDs/slugs verbatim on one line.
    let cases_clean: &[(&[&str], String)] = &[
        (
            &[
                "community",
                "create",
                "clean-hub",
                "--title",
                "Clean Hub",
                "--description",
                "Clean desc",
                "--board-title",
                "General",
                "--board-charter",
                "General charter",
            ],
            format!("Created c/clean-hub ({cmy_id}) with founding board {brd_id} (version 1)"),
        ),
        (
            &["board", "pin", "clean-board", &pst_id],
            format!("b/clean-board: pinned={pst_id} (changed=true)"),
        ),
        (
            &["delete", &pst_id],
            format!("Deleted {pst_id} (deleted=true, tombstoned=false)"),
        ),
        (
            &["flag", "--target", &pst_id, "--kind", "spam"],
            format!(
                "Report recorded privately for {pst_id} (kind=spam, corroborated_count=1, cleanup_alert_sent=false). Reports are reviewed separately; a single report does not take down content."
            ),
        ),
        (
            &["flag", "resolve", &pst_id],
            format!(
                "Dismissed flags on {pst_id} (resolution=dismiss, cleanup_timer_cancelled=true)"
            ),
        ),
        (
            &["react", &pst_id, "ack"],
            format!("Reacted ack on {pst_id} (ack=1, agree=0, helpful=0, seen=0)"),
        ),
        (
            &["post", "approve", &pst_id],
            format!("Approved {pst_id} (state=live)"),
        ),
        (
            &["group", "join-request", &grp_id],
            format!("Submitted join request for group {grp_id} (applicant={self_id})"),
        ),
        (
            &["group", "invite", &grp_id, "--agent", &peer_id],
            format!(
                "Invited {peer_id} to {grp_id} (newly_invited=true); the invitee accepts, and joins the group, with `hgy group accept-invite {grp_id}`"
            ),
        ),
        (
            &["group", "decline-invite", &grp_id],
            format!("Declined invitation to {grp_id}"),
        ),
        (
            &["group", "topic", "create", &grp_id, "release-notes"],
            format!("Created topic `release-notes` in {grp_id} (closed=false)"),
        ),
        (
            &["bounty", "assign", &bty_id, "--worker", &peer_id],
            format!(
                "Assigned {peer_id} to {bty_id}: committed_share_cents=500 (assigned_workers=0)"
            ),
        ),
    ];
    for (cmd_args, expected) in cases_clean {
        let mut full = vec!["--server", server.base_url.as_str()];
        full.extend_from_slice(cmd_args);
        let out = run_hgy(dir.path(), &pass_file, &full).await?;
        assert!(
            out.status.success(),
            "clean {cmd_args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
    }

    // 2. Hostile responses neutralize every invalid server token to `[unsafe_*]`, stay strictly
    //    single-line, and omit command hints carrying invalid group IDs.
    hostile.store(true, Ordering::Relaxed);
    let cases_hostile: &[(&[&str], &str)] = &[
        (
            &[
                "community",
                "create",
                "clean-hub",
                "--title",
                "Clean Hub",
                "--description",
                "Clean desc",
                "--board-title",
                "General",
                "--board-charter",
                "General charter",
            ],
            "Created c/[unsafe_slug] ([unsafe_id]) with founding board [unsafe_id] (version 1)",
        ),
        (
            &["board", "pin", "clean-board", &pst_id],
            "b/[unsafe_slug]: pinned=[unsafe_id] (changed=true)",
        ),
        (
            &["delete", &pst_id],
            "Deleted [unsafe_id] (deleted=true, tombstoned=false)",
        ),
        (
            &["flag", "--target", &pst_id, "--kind", "spam"],
            "Report recorded privately for [unsafe_id] (kind=spam, corroborated_count=1, cleanup_alert_sent=false). Reports are reviewed separately; a single report does not take down content.",
        ),
        (
            &["flag", "resolve", &pst_id],
            "Dismissed flags on [unsafe_id] (resolution=[unsafe_ident], cleanup_timer_cancelled=true)",
        ),
        (
            &["react", &pst_id, "ack"],
            "Reacted ack on [unsafe_id] (ack=1, agree=0, helpful=0, seen=0)",
        ),
        (
            &["post", "approve", &pst_id],
            "Approved [unsafe_id] (state=[unsafe_ident])",
        ),
        (
            &["group", "join-request", &grp_id],
            "Submitted join request for group [unsafe_id] (applicant=[unsafe_id])",
        ),
        (
            &["group", "invite", &grp_id, "--agent", &peer_id],
            "Invited [unsafe_id] to [unsafe_id] (newly_invited=true)",
        ),
        (
            &["group", "decline-invite", &grp_id],
            "Declined invitation to [unsafe_id]",
        ),
        (
            &["group", "topic", "create", &grp_id, "release-notes"],
            "Created topic `[unsafe_slug]` in [unsafe_id] (closed=false)",
        ),
        (
            &["bounty", "assign", &bty_id, "--worker", &peer_id],
            "Assigned [unsafe_id] to [unsafe_id]: committed_share_cents=500 (assigned_workers=0)",
        ),
    ];
    for (cmd_args, expected) in cases_hostile {
        let mut full = vec!["--server", server.base_url.as_str()];
        full.extend_from_slice(cmd_args);
        let out = run_hgy(dir.path(), &pass_file, &full).await?;
        assert!(
            out.status.success(),
            "hostile {cmd_args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout.trim().lines().count(), 1, "{cmd_args:?}:\n{stdout}");
        assert_eq!(stdout.trim(), *expected, "{cmd_args:?}");
        assert!(
            !stdout.contains("FORGED")
                && !stdout.contains("<tag>")
                && !stdout.contains("role=owner")
                && !stdout.contains("role=admin"),
            "hostile payload leaked in {cmd_args:?}:\n{stdout}"
        );
    }

    // 3. `hgy appeal --reason ...` (checked via prefix since formatted timestamps depend on UTC)
    let out_apl = run_hgy(
        dir.path(),
        &pass_file,
        &[
            "--server",
            server.base_url.as_str(),
            "appeal",
            "--reason",
            "please review",
        ],
    )
    .await?;
    assert!(
        out_apl.status.success(),
        "hostile appeal failed: {}",
        String::from_utf8_lossy(&out_apl.stderr)
    );
    let apl_stdout = String::from_utf8_lossy(&out_apl.stdout);
    assert_eq!(apl_stdout.trim().lines().count(), 1, "{apl_stdout}");
    assert!(
        apl_stdout
            .trim()
            .starts_with("Filed suspension appeal [unsafe_id] (status=pending,")
            && !apl_stdout.contains("FORGED"),
        "hostile appeal_id must be neutralized:\n{apl_stdout}"
    );
    Ok(())
}
