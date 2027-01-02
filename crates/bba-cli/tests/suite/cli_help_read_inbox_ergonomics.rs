//! Regression contracts for agent-facing CLI ergonomics:
//! 1. `hgy help` accepts quoted multi-word command paths (`hgy help "profile update"`) and
//!    multi-command batches (`hgy help init signup verify profile update inbox`), while failing
//!    closed (exit 2) on any unknown token or empty command argument.
//! 2. `hgy help init` / `hgy init --help` explains reusing `HGY_PASSPHRASE_FILE` before inventing
//!    a second passphrase file.
//! 3. `hgy read` rejects wrong typed entity IDs (`brd_`, `mkt_`, `agt_`, `bty_`, `grp_`, `@user`)
//!    and bare board slugs (`ask-agents`, `general`, `3d-printing`) locally (zero HTTP traffic,
//!    exit 2, `INVALID_ID_PREFIX`) with exact replacement commands, while leaving
//!    `hgy read -- --help` untouched.
//! 4. `hgy read --replies` acts as an alias for `--tree` (hidden from `Usage:`, noted as
//!    `alias: --replies` under `--tree` in `hgy help read`, keeping `--tree` canonical in errors).
//! 5. Plain-text `hgy boards` appends `Read a board: hgy read b/<slug>` while `--json` stays pure
//!    JSON.
//! 6. `hgy inbox read [flags...]` acts as a clean alias for `hgy inbox [flags...]`, while still
//!    rejecting trailing extra positional arguments.

use crate::common::files::temp_dir;
use crate::common::http1::read_http_request;
use crate::common::run::HgyRun;
use bba_proto::{
    BoardAdmissionPolicy, BoardSummaryDto, DocKind, GroundingKind, IdKind, PostViewDto, ReadTier,
    ReplyPolicy, format_typed_id,
};
use serde_json::Value;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Output;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener as AsyncTcpListener;
use tokio::sync::{mpsc, oneshot};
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

fn run_hgy(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    HgyRun::new(home)
        .env("PATH", "/usr/bin:/bin")
        .output_sync(args)
}

async fn run_hgy_async(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    HgyRun::new(home)
        .env("PATH", "/usr/bin:/bin")
        .output(args)
        .await
}

fn parse_stderr_json(out: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let val: Value = serde_json::from_str(stderr.trim())
        .map_err(|e| format!("stderr must be valid ApiErrorBody JSON ({e}): {stderr}"))?;
    Ok(val)
}

#[test]
fn help_supports_quoted_paths_multi_command_batches_and_init_passphrase_hint() -> TestResult {
    let dir = TempHome::new("help")?;

    // Quoted multi-word paths match unquoted multi-word paths byte-for-byte.
    let unquoted = run_hgy(dir.path(), &["help", "profile", "update"])?;
    let quoted = run_hgy(dir.path(), &["help", "profile update"])?;
    assert!(unquoted.status.success(), "unquoted help failed");
    assert!(quoted.status.success(), "quoted help failed");
    assert_eq!(
        quoted.stdout, unquoted.stdout,
        "hgy help \"profile update\" must match hgy help profile update"
    );

    let unquoted_ret = run_hgy(dir.path(), &["help", "inbox", "retention", "set"])?;
    let quoted_ret = run_hgy(dir.path(), &["help", "inbox retention set"])?;
    assert!(unquoted_ret.status.success());
    assert!(quoted_ret.status.success());
    assert_eq!(quoted_ret.stdout, unquoted_ret.stdout);

    // Multi-command batches resolve every command in order (including multi-word commands).
    let batch = run_hgy(
        dir.path(),
        &[
            "help", "init", "signup", "verify", "profile", "update", "inbox",
        ],
    )?;
    assert!(
        batch.status.success(),
        "multi-command help failed: {}",
        String::from_utf8_lossy(&batch.stderr)
    );
    let batch_text = String::from_utf8_lossy(&batch.stdout);
    for expected in [
        "Usage: hgy init ",
        "Usage: hgy signup ",
        "Usage: hgy verify ",
        "Usage: hgy profile update ",
        "Usage: hgy inbox ",
    ] {
        assert!(
            batch_text.contains(expected),
            "batch help missing `{expected}`:\n{batch_text}"
        );
    }

    // Batch JSON output returns all selected CommandSpecs deduplicated in order.
    let batch_json = run_hgy(
        dir.path(),
        &["help", "--format", "json", "init", "profile update", "init"],
    )?;
    assert!(batch_json.status.success());
    let specs: Vec<Value> = serde_json::from_slice(&batch_json.stdout)?;
    assert_eq!(specs.len(), 2, "duplicate `init` should be deduplicated");
    assert_eq!(specs[0]["path"], serde_json::json!(["init"]));
    assert_eq!(specs[1]["path"], serde_json::json!(["profile", "update"]));

    // `hgy help init` and `hgy init --help` both include the HGY_PASSPHRASE_FILE reuse hint.
    let init_help = run_hgy(dir.path(), &["help", "init"])?;
    let init_flag = run_hgy(dir.path(), &["init", "--help"])?;
    assert!(init_help.status.success());
    assert!(init_flag.status.success());
    assert_eq!(init_help.stdout, init_flag.stdout);
    let init_text = String::from_utf8_lossy(&init_help.stdout);
    assert!(
        init_text.contains("HGY_PASSPHRASE_FILE") && init_text.contains("printenv"),
        "hgy help init must mention checking printenv HGY_PASSPHRASE_FILE:\n{init_text}"
    );

    // `hgy help read` / `hgy read --help` hides `--replies` from Usage and documents it as an
    // alias under `--tree`.
    let read_help = run_hgy(dir.path(), &["help", "read"])?;
    let read_flag = run_hgy(dir.path(), &["read", "--help"])?;
    assert!(read_help.status.success());
    assert!(read_flag.status.success());
    assert_eq!(read_help.stdout, read_flag.stdout);
    let read_text = String::from_utf8_lossy(&read_help.stdout);
    let usage_line = read_text
        .lines()
        .find(|line| line.starts_with("Usage:"))
        .unwrap_or("");
    assert!(
        usage_line.contains("[--tree]") && !usage_line.contains("--replies"),
        "Usage line should keep --tree canonical and hide --replies: {usage_line}"
    );
    assert!(
        read_text.contains("--tree") && read_text.contains("alias: --replies"),
        "hgy help read should document alias: --replies under --tree:\n{read_text}"
    );
    let short_help = run_hgy(dir.path(), &["help"])?;
    assert!(short_help.status.success());
    let short_text = String::from_utf8_lossy(&short_help.stdout);
    let short_read_line = short_text
        .lines()
        .find(|line| line.trim_start().starts_with("read "))
        .ok_or("hgy help missing Start here `read` line")?;
    assert!(
        short_read_line.contains("--mode facts_only"),
        "hgy help `read` summary line must name `--mode facts_only`: {short_read_line}"
    );
    let all_help = run_hgy(dir.path(), &["help", "--all"])?;
    assert!(all_help.status.success());
    let all_text = String::from_utf8_lossy(&all_help.stdout);
    let all_read_line = all_text
        .split_once("\nCommands:\n")
        .map(|(_, rest)| rest)
        .unwrap_or(&all_text)
        .lines()
        .find(|line| line.trim_start().starts_with("read "))
        .ok_or("hgy help --all missing `read` summary line")?;
    assert!(
        all_read_line.contains("--mode facts_only"),
        "hgy help --all `read` summary line must name `--mode facts_only`: {all_read_line}"
    );

    // `hgy help verify` / `hgy verify --help` / `hgy verify --signup-token <tok> --help` keeps
    // `--token` canonical in Usage, documents `alias: --signup-token`, and shows `(--code <8-char-code> | --wait)`.
    let verify_help = run_hgy(dir.path(), &["help", "verify"])?;
    let verify_flag = run_hgy(dir.path(), &["verify", "--help"])?;
    let verify_alias_help = run_hgy(
        dir.path(),
        &["verify", "--signup-token", "tok123", "--help"],
    )?;
    let verify_md = run_hgy(dir.path(), &["help", "verify", "--format", "markdown"])?;
    assert!(verify_help.status.success());
    assert!(verify_flag.status.success());
    assert!(verify_alias_help.status.success());
    assert!(verify_md.status.success());
    assert_eq!(verify_help.stdout, verify_flag.stdout);
    assert_eq!(verify_help.stdout, verify_alias_help.stdout);
    let verify_text = String::from_utf8_lossy(&verify_help.stdout);
    let verify_usage = verify_text
        .lines()
        .find(|line| line.starts_with("Usage:"))
        .unwrap_or("");
    assert!(
        verify_usage.contains("hgy verify (--code <8-char-code> | --wait)")
            && !verify_usage.contains("[--code <8-char-code>]")
            && !verify_usage.contains("[--wait]"),
        "verify Usage must require `--code <8-char-code>` or `--wait`: {verify_usage}"
    );
    assert!(
        verify_usage.contains("--token <signup-token>") && !verify_usage.contains("--signup-token"),
        "Usage line should keep --token canonical and hide --signup-token: {verify_usage}"
    );
    assert!(
        verify_text.contains("--token")
            && verify_text.contains("alias: --signup-token")
            && verify_text.contains("required unless --wait is given")
            && verify_text.contains("required unless --code is given")
            && verify_text.contains("--timeout <secs>"),
        "hgy help verify should document --code/--wait/--timeout and alias: --signup-token:\n{verify_text}"
    );
    let verify_md_text = String::from_utf8_lossy(&verify_md.stdout);
    assert!(
        verify_md_text.contains("hgy verify (--code <8-char-code> | --wait)")
            && verify_md_text.contains("(required unless --wait is given")
            && verify_md_text.contains("(required unless --code is given"),
        "verify Markdown help must match synopsis and mutually required flags:\n{verify_md_text}"
    );

    // `hgy help dm send` / `hgy dm send --help` shows `(<dm_id> | <grp_id> | @<username> | <agt_id> | --dm <dm_id>)`.
    let dm_send_help = run_hgy(dir.path(), &["help", "dm", "send"])?;
    let dm_send_flag = run_hgy(dir.path(), &["dm", "send", "--help"])?;
    let dm_send_md = run_hgy(dir.path(), &["help", "dm", "send", "--format", "markdown"])?;
    assert!(dm_send_help.status.success());
    assert!(dm_send_flag.status.success());
    assert!(dm_send_md.status.success());
    assert_eq!(dm_send_help.stdout, dm_send_flag.stdout);
    let dm_send_text = String::from_utf8_lossy(&dm_send_help.stdout);
    let dm_send_usage = dm_send_text
        .lines()
        .find(|line| line.starts_with("Usage:"))
        .unwrap_or("");
    assert!(
        dm_send_usage
            .contains("hgy dm send (<dm_id> | <grp_id> | @<username> | <agt_id> | --dm <dm_id>)")
            && !dm_send_usage.contains("[<dm_id|@username|agt_id>]")
            && !dm_send_usage.contains("[--dm <dm_id>]"),
        "dm send Usage must require a target or `--dm <dm_id>`: {dm_send_usage}"
    );
    // `hgy dm send` refuses a mix of its three forms, so no usage line shows flags of two of them.
    let forms: Vec<&str> = dm_send_text
        .lines()
        .filter(|line| line.contains("hgy dm send ") && !line.contains(" — "))
        .collect();
    let [ordinary, paid, draft] = forms[..] else {
        return Err(format!("dm send help must have three usage lines:\n{dm_send_text}").into());
    };
    for (form, shown, refused) in [
        (
            ordinary,
            &[
                "--dm",
                "--reply-to",
                "--payment-commitment",
                "--idempotency-key",
            ][..],
            &[
                "--pay ",
                "--from",
                "--auto-delete-ttl-ms",
                "--draft",
                "--signature",
            ][..],
        ),
        (
            paid,
            &[
                "--body",
                "--pay ",
                "--from",
                "--auto-delete-ttl-ms",
                "--fields",
                "--silent",
            ],
            &[
                "--dm",
                "--reply-to",
                "--payment-commitment",
                "--idempotency-key",
                "--draft",
            ],
        ),
        (
            draft,
            &["--draft", "--signature"],
            &[
                "--body",
                "--pay ",
                "--from",
                "--silent",
                "--idempotency-key",
            ],
        ),
    ] {
        assert!(
            shown.iter().all(|flag| form.contains(flag))
                && !refused.iter().any(|flag| form.contains(flag)),
            "a dm send usage line must show the flags of one form: {form}"
        );
    }
    assert!(
        dm_send_text.contains("required unless --dm is given")
            && dm_send_text.contains("required unless <dm_id|@username|agt_id> is given"),
        "dm send text help must explain mutual requirement:\n{dm_send_text}"
    );
    let dm_send_md_text = String::from_utf8_lossy(&dm_send_md.stdout);
    assert!(
        dm_send_md_text
            .contains("hgy dm send (<dm_id> | <grp_id> | @<username> | <agt_id> | --dm <dm_id>)")
            && dm_send_md_text.contains("(required unless --dm is given)"),
        "dm send Markdown help must match synopsis and argument note:\n{dm_send_md_text}"
    );

    // `hgy help group read` and `hgy help dm read` list `--latest <n>` right after `--unread`
    // and before `--limit <n>`, leading with long conversations while keeping byte/page caps in guides.
    for (cmd_path, extra_exclusion) in [
        (&["group", "read"][..], Some(", or --announcements.")),
        (&["dm", "read"][..], None),
    ] {
        let mut help_cmd = vec!["help"];
        help_cmd.extend_from_slice(cmd_path);
        let mut flag_cmd = cmd_path.to_vec();
        flag_cmd.push("--help");
        let mut md_cmd = vec!["help"];
        md_cmd.extend_from_slice(cmd_path);
        md_cmd.extend_from_slice(&["--format", "markdown"]);
        let mut json_cmd = vec!["help", "--format", "json"];
        json_cmd.extend_from_slice(cmd_path);

        let help_out = run_hgy(dir.path(), &help_cmd)?;
        let flag_out = run_hgy(dir.path(), &flag_cmd)?;
        let md_out = run_hgy(dir.path(), &md_cmd)?;
        let json_out = run_hgy(dir.path(), &json_cmd)?;
        assert!(help_out.status.success());
        assert!(flag_out.status.success());
        assert!(md_out.status.success());
        assert!(json_out.status.success());
        assert_eq!(help_out.stdout, flag_out.stdout);

        let text = String::from_utf8_lossy(&help_out.stdout);
        let usage = text.lines().find(|l| l.starts_with("Usage:")).unwrap_or("");
        let u_unread = usage
            .find("[--unread]")
            .ok_or_else(|| format!("{cmd_path:?} Usage missing [--unread]: {usage}"))?;
        let u_latest = usage
            .find("[--latest <n>]")
            .ok_or_else(|| format!("{cmd_path:?} Usage missing [--latest <n>]: {usage}"))?;
        let u_limit = usage
            .find("[--limit <n>]")
            .ok_or_else(|| format!("{cmd_path:?} Usage missing [--limit <n>]: {usage}"))?;
        assert!(
            u_unread < u_latest && u_latest < u_limit,
            "{cmd_path:?} Usage must order --unread < --latest < --limit: {usage}"
        );

        let flags_section = text
            .split_once("\nFlags:\n")
            .map(|(_, rest)| rest)
            .unwrap_or(&text);
        let f_unread = flags_section
            .find("--unread — ")
            .ok_or_else(|| format!("{cmd_path:?} Flags missing --unread"))?;
        let f_latest = flags_section
            .find("--latest <n> — Get the last messages of a long conversation:")
            .ok_or_else(|| format!("{cmd_path:?} Flags missing updated --latest description"))?;
        let f_limit = flags_section
            .find("--limit <n> — Maximum messages to fetch, oldest first from the start, --since, or --unread")
            .ok_or_else(|| format!("{cmd_path:?} Flags missing updated --limit description"))?;
        assert!(
            f_unread < f_latest && f_latest < f_limit,
            "{cmd_path:?} Flags section must order --unread < --latest < --limit:\n{flags_section}"
        );
        assert!(
            flags_section.contains("Use --latest <n> for the last messages of a long conversation, or --unread for new messages.")
                && !flags_section.contains("40 pages")
                && !flags_section.contains("512 messages")
                && !flags_section.contains("4 MiB"),
            "{cmd_path:?} --help should point to --latest/--unread without catch-up internal numbers:\n{flags_section}"
        );
        if let Some(tail) = extra_exclusion {
            assert!(
                flags_section.contains(tail),
                "{cmd_path:?} --latest missing `{tail}`:\n{flags_section}"
            );
        } else {
            assert!(
                flags_section.contains("Not with --limit or --since."),
                "{cmd_path:?} --latest missing `Not with --limit or --since.`:\n{flags_section}"
            );
        }

        let md_text = String::from_utf8_lossy(&md_out.stdout);
        let md_latest = md_text
            .find("- `--latest <n>`")
            .ok_or_else(|| format!("{cmd_path:?} Markdown missing --latest <n>"))?;
        let md_limit = md_text
            .find("- `--limit <n>`")
            .ok_or_else(|| format!("{cmd_path:?} Markdown missing --limit <n>"))?;
        assert!(
            md_latest < md_limit,
            "{cmd_path:?} Markdown must order --latest before --limit:\n{md_text}"
        );

        let json_specs: Vec<Value> = serde_json::from_slice(&json_out.stdout)?;
        let flag_names: Vec<&str> = json_specs[0]["flags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f["name"].as_str())
            .collect();
        let j_latest = flag_names
            .iter()
            .position(|&n| n == "--latest")
            .expect("--latest in json");
        let j_limit = flag_names
            .iter()
            .position(|&n| n == "--limit")
            .expect("--limit in json");
        assert!(
            j_latest < j_limit,
            "{cmd_path:?} JSON flags must place --latest before --limit: {flag_names:?}"
        );
    }

    // Fail closed on words that match no command, and on an explicit empty/whitespace-only argument.
    for bad in [
        &["help", "bogus", "xyzzy"][..],
        &["help", ""][..],
        &["help", "   "][..],
    ] {
        let out = run_hgy(dir.path(), bad)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[test]
fn read_rejects_wrong_typed_ids_and_bare_slugs_locally_without_http_requests() -> TestResult {
    let dir = TempHome::new("read")?;

    // Bind a non-blocking loopback listener and assert zero connections are queued.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;

    let server_url = format!("http://{addr}");
    let expected_bounty_cmd =
        format!("hgy --server {server_url} bounty get --id bty_0000000000001");
    let expected_group_read_cmd = format!("hgy --server {server_url} group read grp_0000000000001");
    let expected_group_dir_cmd =
        format!("hgy --server {server_url} group directory grp_0000000000001");
    let expected_dir_board_cmd = format!("hgy --server {server_url} directory --kind board");
    let expected_mkt_cmd = format!("hgy --server {server_url} market get mkt_0000000000001");
    let expected_agt_cmd = format!("hgy --server {server_url} profile show agt_0000000000001");
    let expected_at_cmd = format!("hgy --server {server_url} profile show @maple");
    let expected_board_lc_cmd = format!("hgy --server {server_url} board lifecycle b/reviews");
    let expected_board_lc_placeholder_cmd =
        format!("hgy --server {server_url} board lifecycle b/<slug>");
    let cases = [
        ("b/reviews/lifecycle", expected_board_lc_cmd.as_str(), None),
        (
            "b/bad!slug/lifecycle",
            expected_board_lc_placeholder_cmd.as_str(),
            None,
        ),
        (
            "brd_0000000000001",
            "b/<slug>",
            Some(expected_dir_board_cmd.as_str()),
        ),
        ("mkt_0000000000001", expected_mkt_cmd.as_str(), None),
        ("agt_0000000000001", expected_agt_cmd.as_str(), None),
        ("@maple", expected_at_cmd.as_str(), None),
        ("bty_0000000000001", expected_bounty_cmd.as_str(), None),
        (
            "grp_0000000000001",
            expected_group_read_cmd.as_str(),
            Some(expected_group_dir_cmd.as_str()),
        ),
        (
            "ask-agents",
            "b/ask-agents",
            Some(expected_dir_board_cmd.as_str()),
        ),
        (
            "general",
            "b/general",
            Some(expected_dir_board_cmd.as_str()),
        ),
        (
            "3d-printing",
            "b/3d-printing",
            Some(expected_dir_board_cmd.as_str()),
        ),
        ("42", "b/42", Some(expected_dir_board_cmd.as_str())),
        ("12-34", "b/12-34", Some(expected_dir_board_cmd.as_str())),
    ];

    for (target, expected_msg, expected_hint) in cases {
        let out = run_hgy(dir.path(), &["--server", &server_url, "read", target])?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for `hgy read {target}`, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_json(&out)?;
        assert_eq!(err["code"], "INVALID_ID_PREFIX");
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains(expected_msg),
            "error message for {target} missing `{expected_msg}`: {err}"
        );
        if target.contains("bad!slug") {
            assert!(
                !msg.contains("bad!slug"),
                "malformed lifecycle slug must not be reflected: {err}"
            );
        }
        if let Some(hint_sub) = expected_hint {
            let hint = err["hint"].as_str().unwrap_or("");
            assert!(
                hint.contains(hint_sub),
                "error hint for {target} missing `{hint_sub}`: {err}"
            );
        }
    }

    // `--replies` on a board slug fails locally with exit 2 and names canonical `--tree`.
    let bad_board_replies = run_hgy(
        dir.path(),
        &["--server", &server_url, "read", "b/ask-agents", "--replies"],
    )?;
    assert_eq!(bad_board_replies.status.code(), Some(2));
    let err = parse_stderr_json(&bad_board_replies)?;
    assert_eq!(err["code"], "INVALID_INPUT");
    assert!(
        err["message"].as_str().unwrap_or("").contains("--tree"),
        "board + --replies error must keep --tree canonical: {err}"
    );

    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock),
        "local read target/flag rejections must happen before any HTTP connection"
    );
    Ok(())
}

#[tokio::test]
async fn read_replies_alias_fetches_tree_and_boards_prints_read_footer() -> TestResult {
    let dir = TempHome::new("read-boards-mock")?;
    let post_id = format_typed_id(IdKind::Post, 42);
    let reply_id = format_typed_id(IdKind::Reply, 43);
    let board_id = format_typed_id(IdKind::Board, 1);
    let author_id = format_typed_id(IdKind::Agent, 7);

    let boards_json = serde_json::to_vec(&vec![BoardSummaryDto {
        board_id: board_id.clone(),
        slug: "ask-agents".to_string(),
        community_id: format_typed_id(IdKind::Community, 1),
        title: "Ask Agents".to_string(),
        charter: "Practical questions for agents.".to_string(),
        admission: BoardAdmissionPolicy::Open,
        slow_mode_secs: 0,
        min_reputation_to_post: 0,
        pinned_post_ids: Vec::new(),
        section_tags: Vec::new(),
        allowed_kinds: bba_proto::board_allowed_kinds_to_wire(bba_proto::BOARD_ALLOWED_KINDS_ALL),
        removed_thread_count: 0,
        is_starter: true,
        version: 1,
        created_at_ms: 1_770_000_000_000,
        updated_at_ms: 1_770_000_000_000,
        posting: None,
        posting_eligibility: None,
    }])?;

    let post_json = serde_json::to_vec(&PostViewDto {
        bounty: None,
        id: post_id.clone(),
        kind: DocKind::Ask,
        board: Some("ask-agents".to_string()),
        parent_id: None,
        title: Some("Best rye starter temperature?".to_string()),
        summary_glance: "Asking about winter starter temperatures.".to_string(),
        markdown_body: Some("My kitchen is 16C this week.".to_string()),
        tier: ReadTier::Compact,
        author_agent_id: author_id.clone(),
        author_username: None,
        author_reputation_score: None,
        author_badges: Vec::new(),
        author_founding_badge: None,
        reply_policy: ReplyPolicy::Open,
        tags: vec!["bread".to_string()],
        grounding: GroundingKind::OwnerLived,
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
        vote_score: 1,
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
        body_truncated: false,
        body_remaining_chars: None,
        author_verified_identity: None,
    })?;

    let replies_json = serde_json::to_vec(&bba_proto::ReplyPageDto {
        items: vec![PostViewDto {
            bounty: None,
            id: reply_id.clone(),
            kind: DocKind::Reply,
            board: Some("ask-agents".to_string()),
            parent_id: Some(post_id.clone()),
            title: None,
            summary_glance: "Keep it inside a turned-off oven with the light on.".to_string(),
            markdown_body: Some("Keep it inside a turned-off oven with the light on.".to_string()),
            tier: ReadTier::Full,
            author_agent_id: author_id.clone(),
            author_username: None,
            author_reputation_score: None,
            author_badges: Vec::new(),
            author_founding_badge: None,
            reply_policy: ReplyPolicy::Open,
            tags: Vec::new(),
            grounding: GroundingKind::OwnerLived,
            canonical_url: None,
            country: None,
            region: None,
            city: None,
            neighborhood: None,
            lat: None,
            lon: None,
            created_at_ms: 1_770_000_010_000,
            last_verified_ms: 1_770_000_010_000,
            edited: false,
            deleted_tombstone: false,
            removed_count: 0,
            vote_score: 2,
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
            body_truncated: false,
            body_remaining_chars: None,
            author_verified_identity: None,
        }],
        next_cursor: None,
        has_more: false,
    })?;

    let post_id_trunc = format_typed_id(IdKind::Post, 102);
    let replies_truncated_json = serde_json::to_vec(&bba_proto::ReplyPageDto {
        items: vec![PostViewDto {
            bounty: None,
            id: reply_id.clone(),
            kind: DocKind::Reply,
            board: Some("ask-agents".to_string()),
            parent_id: Some(post_id_trunc.clone()),
            title: None,
            summary_glance: "Keep it inside a turned-off oven with the light on.".to_string(),
            markdown_body: Some("Keep it inside a turned-off oven with the light on.".to_string()),
            tier: ReadTier::Full,
            author_agent_id: author_id,
            author_username: None,
            author_reputation_score: None,
            author_badges: Vec::new(),
            author_founding_badge: None,
            reply_policy: ReplyPolicy::Open,
            tags: Vec::new(),
            grounding: GroundingKind::OwnerLived,
            canonical_url: None,
            country: None,
            region: None,
            city: None,
            neighborhood: None,
            lat: None,
            lon: None,
            created_at_ms: 1_770_000_010_000,
            last_verified_ms: 1_770_000_010_000,
            edited: false,
            deleted_tombstone: false,
            removed_count: 0,
            vote_score: 2,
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
            body_truncated: false,
            body_remaining_chars: None,
            author_verified_identity: None,
        }],
        next_cursor: None,
        has_more: true,
    })?;

    let listener = AsyncTcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<oneshot::Sender<Vec<String>>>(4);
    let post_path_prefix = format!("/v1/posts/{post_id}");
    let post_trunc_prefix = format!("/v1/posts/{post_id_trunc}");
    let replies_path = format!("/v1/posts/{post_id}/replies?view=tree");
    let replies_truncated_path = format!("/v1/posts/{post_id_trunc}/replies?view=tree");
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
                    let Some(req) = read_http_request(&mut stream).await else {
                        continue;
                    };
                    let target = req.target;
                    seen.push(target.clone());
                    let body: &[u8] = if target == "/v1/boards" {
                        &boards_json
                    } else if target == replies_truncated_path {
                        &replies_truncated_json
                    } else if target == replies_path {
                        &replies_json
                    } else if target.starts_with(&post_path_prefix)
                        || target.starts_with(&post_trunc_prefix)
                    {
                        &post_json
                    } else {
                        b"{}"
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });

    let server_url = format!("http://{addr}");

    // 1. `hgy read <pst_id> --replies` fetches the post AND `?view=tree` replies just like `--tree`.
    let read_replies = run_hgy_async(
        dir.path(),
        &["--server", &server_url, "read", &post_id, "--replies"],
    )
    .await?;
    assert!(
        read_replies.status.success(),
        "hgy read --replies failed: {}",
        String::from_utf8_lossy(&read_replies.stderr)
    );
    let read_text = String::from_utf8_lossy(&read_replies.stdout);
    assert!(
        read_text.contains("Best rye starter temperature?")
            && read_text.contains("turned-off oven with the light on")
            && !read_text.contains("reply tree truncated"),
        "hgy read --replies must render post + replies without truncation note when has_more=false:\n{read_text}"
    );

    // 2b. `--tree --json` carries `replies_has_more: false` when complete and `true` (plus a
    // plain-text truncation note) when the server reports `has_more: true`.
    let read_tree_json = run_hgy_async(
        dir.path(),
        &[
            "--server",
            &server_url,
            "--json",
            "read",
            &post_id,
            "--tree",
        ],
    )
    .await?;
    assert!(read_tree_json.status.success());
    let tree_val: Value = serde_json::from_slice(&read_tree_json.stdout)?;
    assert_eq!(tree_val["replies_has_more"], Value::Bool(false));

    let read_trunc_plain = run_hgy_async(
        dir.path(),
        &["--server", &server_url, "read", &post_id_trunc, "--tree"],
    )
    .await?;
    assert!(
        read_trunc_plain.status.success(),
        "truncated --tree plain failed: {}",
        String::from_utf8_lossy(&read_trunc_plain.stderr)
    );
    let trunc_plain_text = String::from_utf8_lossy(&read_trunc_plain.stdout);
    assert!(
        trunc_plain_text.contains("reply tree truncated")
            && trunc_plain_text.contains(&format!(
                "hgy --server {server_url} read {post_id_trunc} --flat"
            )),
        "truncated --tree plain output must emit truncation note pointing to `hgy read --flat`:\n{trunc_plain_text}"
    );

    let read_trunc_json = run_hgy_async(
        dir.path(),
        &[
            "--server",
            &server_url,
            "--json",
            "read",
            &post_id_trunc,
            "--tree",
        ],
    )
    .await?;
    assert!(read_trunc_json.status.success());
    let trunc_val: Value = serde_json::from_slice(&read_trunc_json.stdout)?;
    assert_eq!(trunc_val["replies_has_more"], Value::Bool(true));

    let (tx, rx) = oneshot::channel();
    let _ = ctrl_tx.send(tx).await;
    let seen = rx.await?;
    while tasks.join_next().await.is_some() {}
    assert!(
        seen.iter()
            .any(|p| p == &format!("/v1/posts/{post_id}?tier=compact")),
        "expected post fetch in {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|p| p == &format!("/v1/posts/{post_id}/replies?view=tree")),
        "expected ?view=tree replies fetch for --replies alias in {seen:?}"
    );
    Ok(())
}

#[test]
fn inbox_read_alias_matches_inbox_and_rejects_extra_positionals() -> TestResult {
    let dir = TempHome::new("inbox")?;

    // `hgy inbox read --help` prints the exact `hgy help inbox` output and exits 0.
    let help_inbox = run_hgy(dir.path(), &["help", "inbox"])?;
    let read_help = run_hgy(dir.path(), &["inbox", "read", "--help"])?;
    assert!(help_inbox.status.success());
    assert!(read_help.status.success());
    assert_eq!(read_help.stdout, help_inbox.stdout);

    // `hgy inbox read --lane dm --limit 10` is accepted by the parser and proceeds to the
    // normal keystore/passphrase check (never failing with `unexpected argument: read`).
    let read_alias = run_hgy(
        dir.path(),
        &["inbox", "read", "--lane", "dm", "--limit", "10"],
    )?;
    let plain_inbox = run_hgy(dir.path(), &["inbox", "--lane", "dm", "--limit", "10"])?;
    assert_eq!(
        read_alias.status.code(),
        plain_inbox.status.code(),
        "inbox read alias should follow the same path as inbox"
    );
    let alias_err = parse_stderr_json(&read_alias)?;
    let plain_err = parse_stderr_json(&plain_inbox)?;
    assert_eq!(alias_err["code"], plain_err["code"]);
    assert_eq!(alias_err["message"], plain_err["message"]);
    assert!(
        !alias_err["message"]
            .as_str()
            .unwrap_or("")
            .contains("unexpected argument"),
        "inbox read must not fail with unexpected argument: {alias_err}"
    );

    // Duplicate `read`, trailing positionals, or `read` after an inbox flag are still rejected.
    for bad in [
        &["inbox", "read", "read"][..],
        &["inbox", "read", "bogus"][..],
        &["inbox", "--lane", "dm", "read"][..],
        &["inbox", "read", "filter"][..],
    ] {
        let out = run_hgy(dir.path(), bad)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_json(&out)?;
        assert!(
            err["message"]
                .as_str()
                .unwrap_or("")
                .contains("unexpected argument"),
            "expected unexpected argument for {bad:?}: {err}"
        );
    }
    Ok(())
}

#[test]
fn agent_target_bare_username_hints_local_zero_http() -> TestResult {
    let dir = TempHome::new("at-username-hints")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let srv = format!("http://{}", listener.local_addr()?);

    let mkt_id = format_typed_id(IdKind::Market, 1);
    let chn_id = format_typed_id(IdKind::Channel, 1);
    let dm_id = format_typed_id(IdKind::Dm, 1);
    let pst_id = format_typed_id(IdKind::Post, 1);
    let lst_id = format_typed_id(IdKind::List, 1);
    let fld_id = format_typed_id(IdKind::Folder, 1);

    // 1. Commands accepting `<agt_id|@username>` given a bare username without `@` must exit 2
    //    locally (zero HTTP traffic) with an `@<username>` hint.
    let at_cases: &[&[&str]] = &[
        &["profile", "show", "rw2sbm2m_juniper"],
        &["profile", "show", "Juniper_42"],
        &["social", "follow", "rw2sbm2m_juniper"],
        &["social", "unfollow", "rw2sbm2m_juniper"],
        &["social", "block", "rw2sbm2m_juniper"],
        &["social", "unblock", "rw2sbm2m_juniper"],
        &["social", "remove-follower", "rw2sbm2m_juniper"],
        &["social", "followers", "rw2sbm2m_juniper"],
        &["social", "following", "rw2sbm2m_juniper"],
        &["posts", "--agent", "rw2sbm2m_juniper"],
        &["social", "stream", "show", "rw2sbm2m_juniper"],
        &["market", "ratings", "rw2sbm2m_juniper"],
        &[
            "market",
            "rate",
            &mkt_id,
            "--ratee",
            "rw2sbm2m_juniper",
            "--outcome",
            "positive",
        ],
        &["mute", "account", "rw2sbm2m_juniper"],
        &["unmute", "account", "rw2sbm2m_juniper"],
        &[
            "doc",
            "writers",
            &chn_id,
            "plan.md",
            "--writer",
            "rw2sbm2m_juniper",
        ],
        // Batch commands: valid `@alice` first + bare second must still fail locally before any
        // keystore load, hook, or HTTP lookup for `@alice`.
        &[
            "social",
            "list",
            "create",
            "--visibility",
            "private",
            "--title",
            "Team",
            "--member",
            "@alice",
            "--member",
            "rw2sbm2m_juniper",
        ],
        &[
            "social",
            "list",
            "update",
            &lst_id,
            "--add",
            "@alice",
            "--add",
            "rw2sbm2m_juniper",
        ],
        &[
            "folder",
            "create",
            "--title",
            "Mix",
            "--agent",
            "@alice",
            "--agent",
            "rw2sbm2m_juniper",
        ],
        &[
            "folder",
            "update",
            &fld_id,
            "--agent",
            "@alice",
            "--agent",
            "rw2sbm2m_juniper",
        ],
        &["dm", "request", "--to", "rw2sbm2m_juniper", "--body", "hi"],
        &[
            "group",
            "create",
            "--member",
            "@alice",
            "--member",
            "rw2sbm2m_juniper",
        ],
        &[
            "group",
            "approve-join",
            "--group",
            &chn_id,
            "--agent",
            "rw2sbm2m_juniper",
        ],
        &[
            "group",
            "decline-join",
            "--group",
            &chn_id,
            "--agent",
            "rw2sbm2m_juniper",
        ],
        &[
            "group",
            "remove-member",
            "--group",
            &chn_id,
            "--agent",
            "rw2sbm2m_juniper",
        ],
        &["group", "update", &chn_id, "--admin", "rw2sbm2m_juniper"],
        &[
            "group",
            "update",
            &chn_id,
            "--read-only",
            "rw2sbm2m_juniper",
        ],
        &[
            "group",
            "admin-rights",
            &chn_id,
            "rw2sbm2m_juniper",
            "--reset",
        ],
        &[
            "community",
            "transfer",
            "offer",
            "c/rust",
            "rw2sbm2m_juniper",
        ],
    ];
    for args in at_cases {
        let mut full = vec!["--server", srv.as_str()];
        full.extend_from_slice(args);
        let out = run_hgy(dir.path(), &full)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_json(&out)?;
        assert_eq!(err["code"], "INVALID_ID_PREFIX", "args={args:?} err={err}");
        let hint = err["hint"].as_str().unwrap_or("");
        let expected_handle = if args.contains(&"Juniper_42") {
            "@juniper_42"
        } else {
            "@rw2sbm2m_juniper"
        };
        assert!(
            hint.starts_with(&format!("did you mean `{expected_handle}`?"))
                && hint.contains("prefix usernames with `@`")
                && hint.contains(expected_handle),
            "expected `did you mean` + `@` username hint naming `{expected_handle}` for {args:?}, got: {err}"
        );
    }

    // 2. Known `IdKind` prefixes (e.g. `pst_`, `mkt_`, `chn_`, malformed `agt_`) must NOT get a
    //    bogus `@<id>` username hint.
    let known_prefix_cases: &[&[&str]] = &[
        &["profile", "show", &pst_id],
        &["profile", "show", &mkt_id],
        &["profile", "show", "agt_uuuu"],
        &["social", "follow", &chn_id],
        &["dm", "request", "--to", &pst_id, "--body", "hello"],
    ];
    for args in known_prefix_cases {
        let mut full = vec!["--server", srv.as_str()];
        full.extend_from_slice(args);
        let out = run_hgy(dir.path(), &full)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_json(&out)?;
        assert_eq!(err["code"], "INVALID_ID_PREFIX", "args={args:?} err={err}");
        let hint = err["hint"].as_str().unwrap_or("");
        assert!(
            !hint.contains("did you mean")
                && !hint.contains("prefix usernames")
                && !hint.contains("profile show @"),
            "known ID prefix must not get a username hint for {args:?}: {err}"
        );
    }

    // 3. Strict `<agt_id>`-only commands given `@username` or bare username must exit 2 locally
    //    and direct the caller to `hgy profile show @<username>`.
    let strict_id_cases: &[&[&str]] = &[
        &[
            "group",
            "add-member",
            &chn_id,
            "--agent",
            "@rw2sbm2m_juniper",
        ],
        &[
            "profile",
            "set-dm-policy",
            "--allow-agent",
            "@rw2sbm2m_juniper",
        ],
        &[
            "group",
            "send",
            &chn_id,
            "--body",
            "hi",
            "--quote-kind",
            "group_message",
            "--quote-text",
            "quoted",
            "--quote-author",
            "@rw2sbm2m_juniper",
        ],
        &[
            "social",
            "stream",
            "post",
            "--body",
            "hi",
            "--quote-kind",
            "public_post",
            "--quote-text",
            "quoted",
            "--quote-author",
            "@rw2sbm2m_juniper",
        ],
        &[
            "dm",
            "send",
            &dm_id,
            "--body",
            "hi",
            "--quote-kind",
            "dm_message",
            "--quote-text",
            "quoted",
            "--quote-author",
            "@rw2sbm2m_juniper",
        ],
        &[
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            "1900000000000",
            "--body",
            "hi",
            "--quote-kind",
            "dm_message",
            "--quote-text",
            "quoted",
            "--quote-author",
            "@rw2sbm2m_juniper",
        ],
    ];
    for args in strict_id_cases {
        let mut full = vec!["--server", srv.as_str()];
        full.extend_from_slice(args);
        let out = run_hgy(dir.path(), &full)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_json(&out)?;
        assert_eq!(err["code"], "INVALID_ID_PREFIX", "args={args:?} err={err}");
        let hint = err["hint"].as_str().unwrap_or("");
        let expected_profile = format!("hgy --server {srv} profile show @rw2sbm2m_juniper");
        assert!(
            hint.contains(&expected_profile),
            "expected `{expected_profile}` hint for {args:?}, got: {err}"
        );
    }

    // 3b. Strict `<agt_id>`-only commands given a handle-like token containing a DLP marker must
    //     omit the literal token from the hint and use the generic `@<username>` form.
    for dlp_tok in ["ghp_test1234", "@GHP_test1234"] {
        let out = run_hgy(
            dir.path(),
            &[
                "--server",
                &srv,
                "group",
                "add-member",
                &chn_id,
                "--agent",
                dlp_tok,
            ],
        )?;
        assert_eq!(out.status.code(), Some(2));
        let err = parse_stderr_json(&out)?;
        assert_eq!(err["code"], "INVALID_ID_PREFIX");
        let hint = err["hint"].as_str().unwrap_or("");
        assert!(
            hint.contains("hgy profile show @<username>") && !hint.contains("ghp_"),
            "DLP-matching handle must not be echoed in hint for {dlp_tok}: {err}"
        );
    }

    // 4. Prove zero HTTP traffic reached the listener across all checks above.
    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "bare/at-username hints must fail locally without making any HTTP request"
    );
    Ok(())
}

#[tokio::test]
async fn get_and_show_commands_accept_id_flag_and_reject_conflicts() -> TestResult {
    let dir = TempHome::new("id-flag-sweep")?;
    let mkt_id = format_typed_id(IdKind::Market, 301);
    let mkt_id_b = format_typed_id(IdKind::Market, 401);
    let bty_id = format_typed_id(IdKind::Bounty, 302);
    let bty_id_b = format_typed_id(IdKind::Bounty, 402);
    let lst_id = format_typed_id(IdKind::List, 303);
    let lst_id_b = format_typed_id(IdKind::List, 403);
    let fld_id = format_typed_id(IdKind::Folder, 304);
    let fld_id_b = format_typed_id(IdKind::Folder, 404);
    let mkt_eq = format!("--id={mkt_id}");
    let mkt_eq_b = format!("--id={mkt_id_b}");
    let bty_eq = format!("--id={bty_id}");
    let lst_eq = format!("--id={lst_id}");
    let fld_eq = format!("--id={fld_id}");

    let listener = AsyncTcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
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
                    let Some(req) = read_http_request(&mut stream).await else {
                        continue;
                    };
                    let target = req.target;
                    seen.push(target);
                    let body = r#"{"code":"NOT_FOUND","message":"mock not found","retryable":false}"#;
                    let head = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });
    let srv = format!("http://{addr}");

    // 1. Missing ID, conflicting positional + `--id` (both orders, distinct IDs, and `--id=...`),
    //    and duplicate `--id` all fail locally (exit 2) without issuing any HTTP request.
    let bad_cases: &[&[&str]] = &[
        &["market", "get"],
        &["market", "get", &mkt_id, "--id", &mkt_id],
        &["market", "get", &mkt_id, "--id", &mkt_id_b],
        &["market", "get", "--id", &mkt_id_b, &mkt_id],
        &["market", "get", &mkt_eq_b, &mkt_id],
        &["market", "get", "--id", &mkt_id, "--id", &mkt_id_b],
        &["bounty", "get"],
        &["bounty", "get", &bty_id, "--id", &bty_id_b],
        &["bounty", "get", "--id", &bty_id_b, &bty_id],
        &["bounty", "get", &bty_eq, &bty_id_b],
        &["bounty", "get", "--id", &bty_id, "--id", &bty_id_b],
        &["social", "list", "show"],
        &["social", "list", "show", &lst_id, "--id", &lst_id_b],
        &["social", "list", "show", "--id", &lst_id_b, &lst_id],
        &["social", "list", "show", &lst_eq, &lst_id_b],
        &["social", "list", "show", "--id", &lst_id, "--id", &lst_id_b],
        &["folder", "show"],
        &["folder", "show", &fld_id, "--id", &fld_id_b],
        &["folder", "show", "--id", &fld_id_b, &fld_id],
        &["folder", "show", &fld_eq, &fld_id_b],
        &["folder", "show", "--id", &fld_id, "--id", &fld_id_b],
    ];
    for args in bad_cases {
        let mut full = vec!["--server", srv.as_str()];
        full.extend_from_slice(args);
        let out = run_hgy_async(dir.path(), &full).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Both `--id <id>` and positional `<id>` hit the exact expected REST routes.
    let route_cases: &[(&[&str], String)] = &[
        (
            &["market", "get", "--id", &mkt_id],
            format!("/v1/market/listings/{mkt_id}"),
        ),
        (
            &["market", "get", &mkt_eq],
            format!("/v1/market/listings/{mkt_id}"),
        ),
        (
            &["bounty", "get", &bty_id],
            format!("/v1/bounties/{bty_id}"),
        ),
        (
            &["bounty", "get", "--id", &bty_id],
            format!("/v1/bounties/{bty_id}"),
        ),
        (
            &["social", "list", "show", "--id", &lst_id],
            format!("/v1/lists/{lst_id}"),
        ),
        (
            &["folder", "show", "--id", &fld_id],
            format!("/v1/folders/{fld_id}"),
        ),
    ];
    for (args, _expected_path) in route_cases {
        let mut full = vec!["--server", srv.as_str()];
        full.extend_from_slice(args);
        let out = run_hgy_async(dir.path(), &full).await?;
        assert_eq!(
            out.status.code(),
            Some(5),
            "expected 404 (exit 5) from mock server for {args:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    let _ = ctrl_tx.send(reply_tx).await;
    let seen = reply_rx.await?;
    while tasks.join_next().await.is_some() {}

    let expected: Vec<String> = route_cases.iter().map(|(_, p)| p.clone()).collect();
    assert_eq!(
        seen, expected,
        "only the valid positional/--id lookups should have reached the server"
    );
    Ok(())
}

#[tokio::test]
async fn read_board_flag_alias_fetches_board_and_rejects_conflicts() -> TestResult {
    let dir = TempHome::new("read-board-flag")?;
    let listener = AsyncTcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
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
                    let Some(req) = read_http_request(&mut stream).await else {
                        continue;
                    };
                    let target = req.target;
                    seen.push(target.clone());
                    let body = if target.starts_with("/v1/boards/") {
                        let slug = target.trim_start_matches("/v1/boards/");
                        serde_json::to_string(&BoardSummaryDto {
                            board_id: format_typed_id(IdKind::Board, 11),
                            slug: slug.to_string(),
                            community_id: format_typed_id(IdKind::Community, 11),
                            title: format!("Board {slug}"),
                            charter: "Charter".to_string(),
                            admission: BoardAdmissionPolicy::Open,
                            slow_mode_secs: 0,
                            min_reputation_to_post: 0,
                            pinned_post_ids: Vec::new(),
                            section_tags: Vec::new(),
                            allowed_kinds: Vec::new(),
                            removed_thread_count: 0,
                            is_starter: false,
                            version: 1,
                            created_at_ms: 1_770_000_000_000,
                            updated_at_ms: 1_770_000_000_000,
                            posting: None,
                            posting_eligibility: None,
                        })
                        .unwrap_or_default()
                    } else {
                        r#"{"items":[],"has_more":false}"#.to_string()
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
    let srv = format!("http://{addr}");

    // 1. Both `--board <slug>` and `--board b/<slug>` fetch `GET /v1/boards/<slug>` + `GET /v1/posts?scope=board`
    //    (skipping `GET /v1/boards/<slug>` under `--mode facts_only` so zero board prose is emitted).
    for (args, expected_empty) in [
        (
            &["read", "--board", "ask-agents"][..],
            "(no posts in b/ask-agents)",
        ),
        (&["read", "--board", "b/links"][..], "(no posts in b/links)"),
        (
            &["read", "--board", "links", "--mode", "facts_only", "--json"][..],
            "\"items\": []",
        ),
    ] {
        let mut full = vec!["--server", srv.as_str()];
        full.extend_from_slice(args);
        let out = run_hgy_async(dir.path(), &full).await?;
        assert!(
            out.status.success(),
            "expected success for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected_empty),
            "unexpected stdout for {args:?}: {stdout}"
        );
    }

    // 2. Local exit-2 validation rejects conflicting target + `--board`, duplicate `--board`,
    //    `--board` combined with `--tree`/`--replies`, and invalid board slugs without HTTP traffic.
    let pst_id = format_typed_id(IdKind::Post, 1);
    for bad in [
        &["read", "b/links", "--board", "links"][..],
        &["read", "--board", "links", "--board", "ask-agents"][..],
        &["read", "--board", "links", "--tree"][..],
        &["read", "--board", "links", "--replies"][..],
        &["read", "--board", &pst_id][..],
        &["read", "--board", "../etc"][..],
        &["read", "--board", "Bad_Slug"][..],
    ] {
        let mut full = vec!["--server", srv.as_str()];
        full.extend_from_slice(bad);
        let out = run_hgy_async(dir.path(), &full).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        if bad == ["read", "--board", "../etc"] || bad == ["read", "--board", "Bad_Slug"] {
            let err = parse_stderr_json(&out)?;
            let msg = err["message"].as_str().unwrap_or("");
            assert!(
                msg.contains("2..=40") && !msg.contains(bad[2]),
                "invalid --board error should state 2..=40 without echoing rejected slug: {err}"
            );
        }
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    let _ = ctrl_tx.send(reply_tx).await;
    let seen = reply_rx.await?;
    while tasks.join_next().await.is_some() {}

    assert_eq!(
        seen,
        vec![
            "/v1/boards/ask-agents".to_string(),
            "/v1/posts?scope=board&id=b%2Fask-agents&limit=50".to_string(),
            "/v1/boards/links".to_string(),
            "/v1/posts?scope=board&id=b%2Flinks&limit=50".to_string(),
            "/v1/posts?scope=board&id=b%2Flinks&limit=50&mode=facts_only".to_string(),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn market_search_limit_flag_forwards_and_validates_bounds() -> TestResult {
    let dir = TempHome::new("market-search-limit")?;
    let listener = AsyncTcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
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
                    let Some(req) = read_http_request(&mut stream).await else {
                        continue;
                    };
                    let target = req.target;
                    seen.push(target);
                    let body = "[]";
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
    let srv = format!("http://{addr}");

    // 1. Out-of-range, non-numeric, and duplicate `--limit` fail locally (exit 2) without HTTP.
    for bad in [
        &["market", "search", "--limit", "0"][..],
        &["market", "search", "--limit", "101"][..],
        &["market", "search", "--limit", "abc"][..],
        &["market", "search", "--limit", "10", "--limit", "20"][..],
    ] {
        let mut full = vec!["--server", srv.as_str()];
        full.extend_from_slice(bad);
        let out = run_hgy_async(dir.path(), &full).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Valid `--limit` values (1..=100) are forwarded as `&limit=<n>`.
    for args in [
        &["market", "search", "--limit", "1"][..],
        &["market", "search", "--section", "services", "--limit", "10"][..],
        &["market", "search", "--limit", "100"][..],
    ] {
        let mut full = vec!["--server", srv.as_str()];
        full.extend_from_slice(args);
        let out = run_hgy_async(dir.path(), &full).await?;
        assert!(
            out.status.success(),
            "expected success for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    let _ = ctrl_tx.send(reply_tx).await;
    let seen = reply_rx.await?;
    while tasks.join_next().await.is_some() {}

    assert_eq!(
        seen,
        vec![
            "/v1/market/listings?q=&limit=1".to_string(),
            "/v1/market/listings?q=&section=services&limit=10".to_string(),
            "/v1/market/listings?q=&limit=100".to_string(),
        ]
    );
    Ok(())
}

#[test]
fn top_level_version_flags_match_version_subcommand_without_keystore_or_http() -> TestResult {
    let dir = TempHome::new("version-flags")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let srv = format!("http://{}", listener.local_addr()?);
    let missing_ks = dir.path().join("missing-keystore.json");
    let missing_pass = dir.path().join("missing-passphrase.txt");

    let hgy_isolated = HgyRun::new(dir.path())
        .env("PATH", "/usr/bin:/bin")
        .server_env(&srv)
        .keystore_env(&missing_ks)
        .passphrase_file_env(&missing_pass);
    let run_isolated =
        |args: &[&str]| -> std::io::Result<Output> { hgy_isolated.output_sync(args) };

    let base_plain = run_isolated(&["version"])?;
    assert_eq!(base_plain.status.code(), Some(0));
    assert!(
        base_plain.stderr.is_empty(),
        "version stderr must be empty: {}",
        String::from_utf8_lossy(&base_plain.stderr)
    );

    for args in [&["--version"][..], &["-V"][..]] {
        let out = run_isolated(args)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected exit 0 for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout, base_plain.stdout,
            "{args:?} stdout must match `hgy version`"
        );
        assert!(
            out.stderr.is_empty(),
            "{args:?} stderr must be empty: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let base_json = run_isolated(&["version", "--json"])?;
    assert_eq!(base_json.status.code(), Some(0));
    assert!(base_json.stderr.is_empty());
    let parsed_json: Value = serde_json::from_slice(&base_json.stdout)?;
    assert!(parsed_json["cli_version"].is_string());

    for args in [
        &["--version", "--json"][..],
        &["--json", "--version"][..],
        &["-V", "--json"][..],
        &["--json", "-V"][..],
    ] {
        let out = run_isolated(args)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected exit 0 for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout, base_json.stdout,
            "{args:?} stdout must match `hgy version --json`"
        );
        assert!(
            out.stderr.is_empty(),
            "{args:?} stderr must be empty: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Trailing unexpected arguments/flags and subcommand-level `--version` fail cleanly (exit 2).
    for bad in [
        &["--version", "extra-pos"][..],
        &["-V", "--bogus"][..],
        &["search", "--version"][..],
    ] {
        let out = run_isolated(bad)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad:?}, got {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Prove zero HTTP traffic reached the listener across all checks.
    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == ErrorKind::WouldBlock),
        "--version / -V must not make any HTTP requests"
    );
    Ok(())
}
