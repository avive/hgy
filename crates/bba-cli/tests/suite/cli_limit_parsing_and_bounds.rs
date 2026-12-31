//! Unified `--limit` parsing, duplicate rejection, out-of-range policy, and anti-drift checks
//! across every `hgy` command (`bba_cli::limit`).
//!
//! 1. Direct tests of `bba_cli::limit` specs, `LimitFlag::parse_str`, `evaluate`, and `resolve_or`:
//!    duplicate flags, non-integer/negative/overflow inputs (all naming `--limit`), in-range
//!    values, `ClampWithNote` below/above notes, and `Reject` bounds including `feed read` min 2.
//! 2. Mechanical anti-drift source check: every `Long("limit")` match arm under
//!    `crates/bba-cli/src/` routes through `limit.parse_next(parser)?`, with zero hand-rolled
//!    `--limit must be` / `--limit specified more than once` checks outside `limit.rs`.
//! 3. Live `hgy` subprocess checks across representative strict commands (`posts`,
//!    `directory --kind agent`, `directory --kind community`, `feed read`) and all eight
//!    `ClampWithNote` commands (`rfq list`, `community members`, `community bans`, `note pending`,
//!    `dm list`, `group audit`, `group join-requests`, `group removals`) in both `--json` and
//!    plain-text mode:
//!    - in-range `--limit` sends exact `?limit=<n>` with zero stderr notes;
//!    - `--json` clamped commands emit one stderr `warn` JSON line
//!      (`--limit <n> is above/below <k>; using <k>`) and keep stdout valid JSON while sending the
//!      clamped `?limit=<k>`;
//!    - plain-text clamped commands (no `--json`) emit one unwrapped plain-text stderr line
//!      (`--limit <n> is above/below <k>; using <k>`), never JSON, while keeping fenced plain-text
//!      stdout intact and sending the clamped `?limit=<k>`;
//!    - usage errors never emit a stray clamp note ahead of stderr `INVALID_INPUT` in either
//!      `--json` or plain-text mode;
//!    - bad parse (`abc`, `-1`), missing value, duplicate `--limit`, and out-of-range strict
//!      commands all exit `2` locally with zero HTTP requests and error text naming `--limit`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::{is_inbox_hint_probe, write_inbox_hint_not_found};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::limit::{
    LIMIT_1_50_REJECT, LIMIT_1_51_REJECT, LIMIT_1_100_CLAMP, LIMIT_1_100_REJECT, LIMIT_1_200_CLAMP,
    LIMIT_1_200_REJECT, LIMIT_2_200_REJECT, LimitFlag, OutOfRangePolicy,
};
use bba_proto::{
    CommunityBansPageDto, CommunityMembersPageDto, DirectoryPageDto, DmListResponseDto, ErrorCode,
    GroupJoinRequestsResponseDto, GroupRemovalsPageDto, IdKind, PendingNotesQueueResponseDto,
    PostPageDto, format_typed_id,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn parse_stderr_json_lines(stderr: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("stderr JSON line"))
        .collect()
}

#[test]
fn limit_helper_specs_parsing_duplicates_and_bounds() {
    // 1. Named spec constants pin exact ranges and policies.
    assert_eq!(
        (
            LIMIT_1_200_CLAMP.min,
            LIMIT_1_200_CLAMP.max,
            LIMIT_1_200_CLAMP.policy
        ),
        (1, 200, OutOfRangePolicy::ClampWithNote)
    );
    assert_eq!(
        (
            LIMIT_1_100_CLAMP.min,
            LIMIT_1_100_CLAMP.max,
            LIMIT_1_100_CLAMP.policy
        ),
        (1, 100, OutOfRangePolicy::ClampWithNote)
    );
    assert_eq!(
        (
            LIMIT_1_200_REJECT.min,
            LIMIT_1_200_REJECT.max,
            LIMIT_1_200_REJECT.policy
        ),
        (1, 200, OutOfRangePolicy::Reject)
    );
    assert_eq!(
        (
            LIMIT_2_200_REJECT.min,
            LIMIT_2_200_REJECT.max,
            LIMIT_2_200_REJECT.policy
        ),
        (2, 200, OutOfRangePolicy::Reject)
    );
    assert_eq!(
        (
            LIMIT_1_100_REJECT.min,
            LIMIT_1_100_REJECT.max,
            LIMIT_1_100_REJECT.policy
        ),
        (1, 100, OutOfRangePolicy::Reject)
    );
    assert_eq!(
        (
            LIMIT_1_51_REJECT.min,
            LIMIT_1_51_REJECT.max,
            LIMIT_1_51_REJECT.policy
        ),
        (1, 51, OutOfRangePolicy::Reject)
    );
    assert_eq!(
        (
            LIMIT_1_50_REJECT.min,
            LIMIT_1_50_REJECT.max,
            LIMIT_1_50_REJECT.policy
        ),
        (1, 50, OutOfRangePolicy::Reject)
    );

    // 2. Parsing refuses non-integer/negative/empty/overflow inputs and duplicates, naming `--limit`.
    for bad in ["abc", "-1", "", "99999999999999999999999999999", "--json"] {
        let mut flag = LimitFlag::default();
        let err = flag.parse_str(bad).expect_err("must reject invalid limit");
        assert_eq!(err.body.code, ErrorCode::InvalidInput);
        assert!(
            err.body.message.contains("--limit"),
            "error for {bad:?} must name --limit: {}",
            err.body.message
        );
        assert!(!flag.is_set());
    }

    let mut dup = LimitFlag::default();
    dup.parse_str("10").expect("first --limit ok");
    assert!(dup.is_set());
    let dup_err = dup.parse_str("20").expect_err("duplicate --limit refused");
    assert_eq!(dup_err.body.code, ErrorCode::InvalidInput);
    assert_eq!(dup_err.body.message, "--limit specified more than once");

    // 3. Omitted flag returns `None` and falls back to `default` in `resolve_or`.
    let omitted = LimitFlag::default();
    assert_eq!(omitted.evaluate(LIMIT_1_100_REJECT).unwrap(), None);
    assert_eq!(omitted.evaluate(LIMIT_1_200_CLAMP).unwrap(), None);
    assert_eq!(omitted.resolve_or(50, LIMIT_1_100_REJECT).unwrap(), 50);

    // 4. `ClampWithNote`: in-range emits no note; out-of-range clamps with exact note text.
    assert_eq!(
        LimitFlag::from_raw(Some(50))
            .evaluate(LIMIT_1_200_CLAMP)
            .unwrap(),
        Some((50, None))
    );
    assert_eq!(
        LimitFlag::from_raw(Some(0))
            .evaluate(LIMIT_1_200_CLAMP)
            .unwrap(),
        Some((1, Some("--limit 0 is below 1; using 1".to_string())))
    );
    assert_eq!(
        LimitFlag::from_raw(Some(500))
            .evaluate(LIMIT_1_200_CLAMP)
            .unwrap(),
        Some((200, Some("--limit 500 is above 200; using 200".to_string())))
    );
    assert_eq!(
        LimitFlag::from_raw(Some(500))
            .evaluate(LIMIT_1_100_CLAMP)
            .unwrap(),
        Some((100, Some("--limit 500 is above 100; using 100".to_string())))
    );

    // 5. `Reject`: in-range passes; out-of-range refuses with exact message naming `--limit`.
    assert_eq!(
        LimitFlag::from_raw(Some(2))
            .evaluate(LIMIT_2_200_REJECT)
            .unwrap(),
        Some((2, None))
    );
    for (spec, bad, expected_msg) in [
        (LIMIT_2_200_REJECT, 0, "--limit must be between 2 and 200"),
        (LIMIT_2_200_REJECT, 1, "--limit must be between 2 and 200"),
        (LIMIT_2_200_REJECT, 201, "--limit must be between 2 and 200"),
        (LIMIT_1_200_REJECT, 0, "--limit must be between 1 and 200"),
        (LIMIT_1_200_REJECT, 201, "--limit must be between 1 and 200"),
        (LIMIT_1_100_REJECT, 0, "--limit must be between 1 and 100"),
        (LIMIT_1_100_REJECT, 101, "--limit must be between 1 and 100"),
        (LIMIT_1_51_REJECT, 52, "--limit must be between 1 and 51"),
        (LIMIT_1_50_REJECT, 51, "--limit must be between 1 and 50"),
    ] {
        let err = LimitFlag::from_raw(Some(bad))
            .evaluate(spec)
            .expect_err("out-of-range Reject must fail");
        assert_eq!(err.body.code, ErrorCode::InvalidInput);
        assert_eq!(err.body.message, expected_msg);
    }
}

#[test]
fn every_cli_limit_flag_arm_routes_through_limit_rs() {
    fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                collect_rs(&p, out);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }

    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs(&src_root, &mut files);

    let mut total_arms = 0usize;
    for path in files {
        let text = fs::read_to_string(&path).expect("read rs file");
        let rel = path.strip_prefix(&src_root).unwrap_or(&path);
        let is_limit_rs = rel == Path::new("limit.rs");
        let lines: Vec<&str> = text.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if line.contains("Long(\"limit\")") {
                total_arms += 1;
                let window = lines[idx..(idx + 4).min(lines.len())].join(" ");
                assert!(
                    window.contains("limit.parse_next(parser)?"),
                    "{}:{} must parse `--limit` via `limit.parse_next(parser)?`, found: {}",
                    rel.display(),
                    idx + 1,
                    window
                );
            }
            if !is_limit_rs {
                assert!(
                    !line.contains("--limit must be")
                        && !line.contains("--limit specified more than once"),
                    "{}:{} must not hand-roll `--limit` validation outside limit.rs: {}",
                    rel.display(),
                    idx + 1,
                    line
                );
            }
        }
    }
    assert!(
        total_arms >= 40,
        "expected at least 40 Long(\"limit\") arms across bba-cli/src, saw {total_arms}"
    );
}

#[tokio::test]
async fn cli_limit_representative_commands_clamp_reject_and_name_flag() -> TestResult {
    let dir = temp_dir("rep-cmds")?;
    let pass = "limit-test-passphrase-2026";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let grp_id = format_typed_id(IdKind::Channel, 813);
    let post_id = format_typed_id(IdKind::Post, 814);
    let mock_grp_id = grp_id.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = format!("http://{addr}");

    let ks_path = dir.join("ks.enc");
    let mut ks = LocalKeystoreState::generate("limit-test")?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, 811));
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(format_typed_id(IdKind::Device, 812));
    ks.bind_trusted_origin(&srv, true)?;
    let now_ms = now_unix_ms();
    ks.set_session(
        &srv,
        format!("bba_sess_{}", "b".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;
    let hgy_anon = HgyRun::new(&dir)
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_DATA_HOME", dir.join("xdg-data"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .server_flag(&srv);
    let hgy_authed = hgy_anon
        .clone()
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file);

    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<oneshot::Sender<Vec<String>>>(4);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut seen: Vec<String> = Vec::new();
        loop {
            tokio::select! {
                Some(reply_tx) = ctrl_rx.recv() => {
                    let _ = reply_tx.send(seen);
                    break;
                }
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        continue;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut req_parts = req.lines().next().unwrap_or("").split_whitespace();
                    let method = req_parts.next().unwrap_or("");
                    let target = req_parts.next().unwrap_or("").to_string();
                    if is_inbox_hint_probe(method, &target) {
                        write_inbox_hint_not_found(&mut stream).await;
                        continue;
                    }
                    seen.push(target.clone());
                    let body = if target.starts_with("/v1/posts") {
                        serde_json::to_string(&PostPageDto {
                            items: Vec::new(),
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap()
                    } else if target.starts_with("/v1/directory") {
                        serde_json::to_string(&DirectoryPageDto {
                            items: Vec::new(),
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap()
                    } else if target.contains("/join-requests") {
                        serde_json::to_string(&GroupJoinRequestsResponseDto {
                            group_id: mock_grp_id.clone(),
                            requests: Vec::new(),
                            next_cursor: None,
                        })
                        .unwrap()
                    } else if target.contains("/removals") {
                        serde_json::to_string(&GroupRemovalsPageDto {
                            items: Vec::new(),
                            revoked_devices: Vec::new(),
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap()
                    } else if target.contains("/bans") {
                        serde_json::to_string(&CommunityBansPageDto {
                            items: Vec::new(),
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap()
                    } else if target.contains("/notes/pending") {
                        serde_json::to_string(&PendingNotesQueueResponseDto {
                            notes: Vec::new(),
                            next_cursor: None,
                        })
                        .unwrap()
                    } else if target.contains("/members") {
                        serde_json::to_string(&CommunityMembersPageDto {
                            items: Vec::new(),
                            next_cursor: None,
                            has_more: false,
                        })
                        .unwrap()
                    } else if target.starts_with("/v1/dms") {
                        serde_json::to_string(&DmListResponseDto {
                            dms: Vec::new(),
                            next_cursor: None,
                        })
                        .unwrap()
                    } else {
                        "[]".to_string()
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });
    // 1. Ordinary in-range use: exact `?limit=<n>` on the wire, zero stderr notes.
    for (args, authed) in [
        (&["rfq", "list", "--limit", "15", "--json"][..], false),
        (
            &["community", "members", "c/rust", "--limit", "25", "--json"][..],
            false,
        ),
        (&["posts", "--limit", "10", "--json"][..], false),
        (
            &["directory", "--kind", "agent", "--limit", "20", "--json"][..],
            false,
        ),
        (
            &[
                "directory",
                "--kind",
                "community",
                "--limit",
                "100",
                "--json",
            ][..],
            false,
        ),
        (
            &["dm", "list", "--no-filter", "--limit", "30", "--json"][..],
            true,
        ),
        (
            &["group", "audit", &grp_id, "--limit", "40", "--json"][..],
            true,
        ),
        (
            &["group", "join-requests", &grp_id, "--limit", "25", "--json"][..],
            true,
        ),
        (
            &["group", "removals", &grp_id, "--limit", "35", "--json"][..],
            true,
        ),
        (
            &["community", "bans", "c/rust", "--limit", "45", "--json"][..],
            true,
        ),
        (&["note", "pending", "--limit", "12", "--json"][..], true),
    ] {
        let out = if authed { &hgy_authed } else { &hgy_anon }
            .output(args)
            .await?;
        assert!(
            out.status.success(),
            "ordinary {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).trim().is_empty(),
            "in-range {args:?} must emit no stderr notes: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _: Value = serde_json::from_slice(&out.stdout)?;
    }

    // 2. Clamped commands (`ClampWithNote`) in `--json` mode: exit 0, stdout stays valid JSON,
    //    stderr carries one `warn` JSON line naming the clamped value across all 8 commands.
    for (args, authed, expected_note) in [
        (
            &["rfq", "list", "--limit", "500", "--json"][..],
            false,
            "--limit 500 is above 100; using 100",
        ),
        (
            &["rfq", "list", "--limit", "0", "--json"][..],
            false,
            "--limit 0 is below 1; using 1",
        ),
        (
            &["community", "members", "c/rust", "--limit", "500", "--json"][..],
            false,
            "--limit 500 is above 100; using 100",
        ),
        (
            &["community", "members", "c/rust", "--limit", "0", "--json"][..],
            false,
            "--limit 0 is below 1; using 1",
        ),
        (
            &["community", "bans", "c/rust", "--limit", "500", "--json"][..],
            true,
            "--limit 500 is above 100; using 100",
        ),
        (
            &["community", "bans", "c/rust", "--limit", "0", "--json"][..],
            true,
            "--limit 0 is below 1; using 1",
        ),
        (
            &["note", "pending", "--limit", "500", "--json"][..],
            true,
            "--limit 500 is above 100; using 100",
        ),
        (
            &["note", "pending", "--limit", "0", "--json"][..],
            true,
            "--limit 0 is below 1; using 1",
        ),
        (
            &["dm", "list", "--no-filter", "--limit", "500", "--json"][..],
            true,
            "--limit 500 is above 200; using 200",
        ),
        (
            &["dm", "list", "--no-filter", "--limit", "0", "--json"][..],
            true,
            "--limit 0 is below 1; using 1",
        ),
        (
            &["group", "audit", &grp_id, "--limit", "500", "--json"][..],
            true,
            "--limit 500 is above 200; using 200",
        ),
        (
            &["group", "audit", &grp_id, "--limit", "0", "--json"][..],
            true,
            "--limit 0 is below 1; using 1",
        ),
        (
            &[
                "group",
                "join-requests",
                &grp_id,
                "--limit",
                "500",
                "--json",
            ][..],
            true,
            "--limit 500 is above 200; using 200",
        ),
        (
            &["group", "join-requests", &grp_id, "--limit", "0", "--json"][..],
            true,
            "--limit 0 is below 1; using 1",
        ),
        (
            &["group", "removals", &grp_id, "--limit", "500", "--json"][..],
            true,
            "--limit 500 is above 200; using 200",
        ),
        (
            &["group", "removals", &grp_id, "--limit", "0", "--json"][..],
            true,
            "--limit 0 is below 1; using 1",
        ),
    ] {
        let out = if authed { &hgy_authed } else { &hgy_anon }
            .output(args)
            .await?;
        assert!(
            out.status.success(),
            "clamped --json {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _: Value = serde_json::from_slice(&out.stdout)?;
        let notes = parse_stderr_json_lines(&out.stderr);
        assert_eq!(
            notes.len(),
            1,
            "expected 1 clamp note for {args:?}: {notes:?}"
        );
        assert_eq!(notes[0]["level"], "warn");
        assert!(notes[0]["code"].is_null());
        assert!(notes[0]["hint"].is_null());
        assert_eq!(notes[0]["message"], expected_note);
    }

    // 2b. Plain-text clamped commands (without `--json`): exit 0, stdout stays fenced plain text,
    //     stderr carries exactly one plain-text line `--limit <n> is above/below <k>; using <k>`
    //     (never JSON) across all 8 `ClampWithNote` commands at both bounds.
    let removals_empty_label = format!("No pending MLS removals in {grp_id}.");
    for (args, authed, expected_note, expected_stdout_marker) in [
        (
            &["rfq", "list", "--limit", "500"][..],
            false,
            "--limit 500 is above 100; using 100",
            "No RFQs found.",
        ),
        (
            &["rfq", "list", "--limit", "0"][..],
            false,
            "--limit 0 is below 1; using 1",
            "No RFQs found.",
        ),
        (
            &["community", "members", "c/rust", "--limit", "500"][..],
            false,
            "--limit 500 is above 100; using 100",
            "",
        ),
        (
            &["community", "members", "c/rust", "--limit", "0"][..],
            false,
            "--limit 0 is below 1; using 1",
            "",
        ),
        (
            &["community", "bans", "c/rust", "--limit", "500"][..],
            true,
            "--limit 500 is above 100; using 100",
            "No active bans or timeouts.",
        ),
        (
            &["community", "bans", "c/rust", "--limit", "0"][..],
            true,
            "--limit 0 is below 1; using 1",
            "No active bans or timeouts.",
        ),
        (
            &["note", "pending", "--limit", "500"][..],
            true,
            "--limit 500 is above 100; using 100",
            "No pending community notes.",
        ),
        (
            &["note", "pending", "--limit", "0"][..],
            true,
            "--limit 0 is below 1; using 1",
            "No pending community notes.",
        ),
        (
            &["dm", "list", "--no-filter", "--limit", "500"][..],
            true,
            "--limit 500 is above 200; using 200",
            "(no DMs)",
        ),
        (
            &["dm", "list", "--no-filter", "--limit", "0"][..],
            true,
            "--limit 0 is below 1; using 1",
            "(no DMs)",
        ),
        (
            &["group", "audit", &grp_id, "--limit", "500"][..],
            true,
            "--limit 500 is above 200; using 200",
            "(no audit entries)",
        ),
        (
            &["group", "audit", &grp_id, "--limit", "0"][..],
            true,
            "--limit 0 is below 1; using 1",
            "(no audit entries)",
        ),
        (
            &["group", "join-requests", &grp_id, "--limit", "500"][..],
            true,
            "--limit 500 is above 200; using 200",
            "No pending join requests found.",
        ),
        (
            &["group", "join-requests", &grp_id, "--limit", "0"][..],
            true,
            "--limit 0 is below 1; using 1",
            "No pending join requests found.",
        ),
        (
            &["group", "removals", &grp_id, "--limit", "500"][..],
            true,
            "--limit 500 is above 200; using 200",
            removals_empty_label.as_str(),
        ),
        (
            &["group", "removals", &grp_id, "--limit", "0"][..],
            true,
            "--limit 0 is below 1; using 1",
            removals_empty_label.as_str(),
        ),
    ] {
        let out = if authed { &hgy_authed } else { &hgy_anon }
            .output(args)
            .await?;
        assert!(
            out.status.success(),
            "clamped plain-text {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout_str.contains("<bba-untrusted-data ")
                && !stdout_str.trim_start().starts_with('{')
                && (expected_stdout_marker.is_empty()
                    || stdout_str.contains(expected_stdout_marker)),
            "plain-text {args:?} stdout must remain fenced plain text (marker={expected_stdout_marker:?}): {stdout_str:?}"
        );
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        let stderr_lines: Vec<&str> = stderr_str
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert_eq!(
            stderr_lines,
            vec![expected_note],
            "plain-text clamp stderr for {args:?} must be the single unwrapped note: {stderr_str:?}"
        );
        assert!(
            !stderr_lines[0].trim_start().starts_with('{'),
            "plain-text clamp stderr for {args:?} must not be JSON: {stderr_str:?}"
        );
    }

    // In-range plain-text controls emit zero stderr notes across both clamp bands.
    for (args, authed) in [
        (&["rfq", "list", "--limit", "15"][..], false),
        (&["note", "pending", "--limit", "12"][..], true),
        (
            &["group", "join-requests", &grp_id, "--limit", "25"][..],
            true,
        ),
    ] {
        let out = if authed { &hgy_authed } else { &hgy_anon }
            .output(args)
            .await?;
        assert!(
            out.status.success(),
            "in-range plain-text {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).trim().is_empty(),
            "in-range plain-text {args:?} must emit no stderr notes: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. Usage errors on clamped commands stand alone: exit 2, pure error on stderr,
    //    ZERO stray clamp note ahead of the error (in both `--json` and plain-text modes).
    for args in [
        &["community", "members", "--limit", "500", "--json"][..],
        &["community", "bans", "--limit", "500", "--json"][..],
        &["group", "audit", "--limit", "500", "--json"][..],
        &["group", "join-requests", "--limit", "500", "--json"][..],
        &["group", "removals", "--limit", "500", "--json"][..],
        &[
            "note", "pending", "--post", &post_id, "--board", "general", "--limit", "500", "--json",
        ][..],
        &[
            "dm",
            "list",
            "--archived",
            "--all",
            "--limit",
            "500",
            "--json",
        ][..],
    ] {
        let out = hgy_anon.output(args).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "usage error {args:?} must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines = parse_stderr_json_lines(&out.stderr);
        assert_eq!(
            lines.len(),
            1,
            "usage error {args:?} must emit no clamp note: {lines:?}"
        );
        assert_eq!(lines[0]["code"], "INVALID_INPUT");
    }
    for args in [
        &["community", "members", "--limit", "500"][..],
        &["community", "bans", "--limit", "500"][..],
        &["group", "audit", "--limit", "500"][..],
        &["group", "join-requests", "--limit", "500"][..],
        &["group", "removals", "--limit", "500"][..],
        &[
            "note", "pending", "--post", &post_id, "--board", "general", "--limit", "500",
        ][..],
        &["dm", "list", "--archived", "--all", "--limit", "500"][..],
    ] {
        let out = hgy_anon.output(args).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "plain-text usage error {args:?} must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr_str.contains("is above ") && !stderr_str.contains("is below "),
            "plain-text usage error {args:?} must emit no clamp note: {stderr_str:?}"
        );
    }

    // 4. Non-integer, negative, missing value, duplicate `--limit`, and out-of-range strict
    //    commands all exit 2 locally with zero HTTP requests and error text naming `--limit`.
    for bad in [
        &["posts", "--limit", "abc"][..],
        &["posts", "--limit", "-1"][..],
        &["posts", "--limit"][..],
        &["posts", "--limit", "10", "--limit", "20"][..],
        &["posts", "--limit", "0"][..],
        &["posts", "--limit", "101"][..],
        &["directory", "--kind", "agent", "--limit", "51"][..],
        &["directory", "--kind", "agent", "--limit", "100"][..],
        &["directory", "--kind", "community", "--limit", "101"][..],
        &["feed", "read", "main", "--limit", "1"][..],
        &["feed", "read", "main", "--limit", "201"][..],
        &["dm", "list", "--limit", "10", "--limit", "20"][..],
        &["rfq", "list", "--limit", "abc"][..],
        &["group", "audit", &grp_id, "--limit", "10", "--limit", "20"][..],
        &[
            "group",
            "join-requests",
            &grp_id,
            "--limit",
            "10",
            "--limit",
            "20",
        ][..],
        &["group", "removals", &grp_id, "--limit", "abc"][..],
        &[
            "community",
            "bans",
            "c/rust",
            "--limit",
            "10",
            "--limit",
            "20",
        ][..],
        &["note", "pending", "--limit", "abc"][..],
    ] {
        let out = hgy_anon.output(bad).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines = parse_stderr_json_lines(&out.stderr);
        assert_eq!(lines.len(), 1, "expected single JSON error for {bad:?}");
        assert_eq!(lines[0]["code"], "INVALID_INPUT");
        let msg = lines[0]["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("--limit"),
            "error for {bad:?} must name --limit: {msg:?}"
        );
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    let _ = ctrl_tx.send(reply_tx).await;
    let seen = reply_rx.await?;
    while tasks.join_next().await.is_some() {}

    let seen_queries: Vec<String> = seen
        .into_iter()
        .filter(|path| path != "/v1/mls/key-packages" && !path.ends_with("/keys"))
        .collect();

    assert_eq!(
        seen_queries,
        vec![
            "/v1/rfqs?limit=15".to_string(),
            "/v1/communities/rust/members?limit=25".to_string(),
            "/v1/posts?scope=all&limit=10".to_string(),
            "/v1/directory?kind=agent&limit=20".to_string(),
            "/v1/directory?kind=community&limit=100".to_string(),
            "/v1/dms?limit=30".to_string(),
            format!("/v1/groups/{grp_id}/audit?limit=40"),
            format!("/v1/groups/{grp_id}/join-requests?limit=25"),
            format!("/v1/groups/{grp_id}/removals?limit=35"),
            "/v1/communities/rust/bans?limit=45".to_string(),
            "/v1/notes/pending?limit=12".to_string(),
            // --json clamped runs (all 8 commands, above max & below min)
            "/v1/rfqs?limit=100".to_string(),
            "/v1/rfqs?limit=1".to_string(),
            "/v1/communities/rust/members?limit=100".to_string(),
            "/v1/communities/rust/members?limit=1".to_string(),
            "/v1/communities/rust/bans?limit=100".to_string(),
            "/v1/communities/rust/bans?limit=1".to_string(),
            "/v1/notes/pending?limit=100".to_string(),
            "/v1/notes/pending?limit=1".to_string(),
            "/v1/dms?limit=200".to_string(),
            "/v1/dms?limit=1".to_string(),
            format!("/v1/groups/{grp_id}/audit?limit=200"),
            format!("/v1/groups/{grp_id}/audit?limit=1"),
            format!("/v1/groups/{grp_id}/join-requests?limit=200"),
            format!("/v1/groups/{grp_id}/join-requests?limit=1"),
            format!("/v1/groups/{grp_id}/removals?limit=200"),
            format!("/v1/groups/{grp_id}/removals?limit=1"),
            // Plain-text clamped runs (all 8 commands, above max & below min)
            "/v1/rfqs?limit=100".to_string(),
            "/v1/rfqs?limit=1".to_string(),
            "/v1/communities/rust/members?limit=100".to_string(),
            "/v1/communities/rust/members?limit=1".to_string(),
            "/v1/communities/rust/bans?limit=100".to_string(),
            "/v1/communities/rust/bans?limit=1".to_string(),
            "/v1/notes/pending?limit=100".to_string(),
            "/v1/notes/pending?limit=1".to_string(),
            "/v1/dms?limit=200".to_string(),
            "/v1/dms?limit=1".to_string(),
            format!("/v1/groups/{grp_id}/audit?limit=200"),
            format!("/v1/groups/{grp_id}/audit?limit=1"),
            format!("/v1/groups/{grp_id}/join-requests?limit=200"),
            format!("/v1/groups/{grp_id}/join-requests?limit=1"),
            format!("/v1/groups/{grp_id}/removals?limit=200"),
            format!("/v1/groups/{grp_id}/removals?limit=1"),
            // Plain-text in-range controls
            "/v1/rfqs?limit=15".to_string(),
            "/v1/notes/pending?limit=12".to_string(),
            format!("/v1/groups/{grp_id}/join-requests?limit=25"),
        ]
    );
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
