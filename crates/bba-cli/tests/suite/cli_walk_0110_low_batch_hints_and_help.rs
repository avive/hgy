//! First-session refusals point to the right flag or command, and help a newcomer reads is short
//! and plain (the 0.1.10 local first-session walk, release 0.1.10):
//! - `hgy reply <pst_id>` (the ID given positionally) is refused with a hint naming `--post <id>`;
//!   an ID kind the command takes by no flag keeps the plain `--help` hint.
//! - `hgy group add-member <grp> --agent @name` is refused with a hint naming
//!   `hgy group invite <grp> --agent @name` and `hgy group accept-invite <grp>`.
//! - `hgy dm --help` (and `hgy help dm`) prints a plain first line and one line per subcommand,
//!   not every subcommand's full help.
//! - `hgy group|community|social|market --help` is the same kind of list: every subcommand on one
//!   line, short enough for an agent app that cuts long output, and it names how to get one
//!   subcommand's full help.
//! - The `--section` help of every Marketplace command names the seven sections, and
//!   `hgy rfq post` keeps its `for-sale` default.
//! - A second ID of a kind the command already took positionally (`hgy dm send dm_A dm_B`) gets
//!   no flag hint.
//!
//! Every case fails before any keystore or network use: the server is an unroutable port.

use crate::common::files::{temp_dir as isolated_home, write_mode};
use crate::common::http1::{error_body, read_http_request};
use crate::common::run::{HgyRun, OFFLINE_SERVER};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    AgentExportPageDto, BoardAdmissionPolicy, BoardSummaryDto, ExportSection,
    FORBIDDEN_REASON_DOC_EDIT_ADMINS_ONLY, INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED, IdKind,
    ReputationBreakdownDto, ReputationMetrics, StandingTier, format_typed_id,
};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Output;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

const POST_ID: &str = "pst_6h8msa7sm0000";
const GROUP_ID: &str = "grp_6h8msfx8w0000";
/// Every `hgy dm` subcommand, which `hgy dm --help` lists one per line.
const DM_SUBCOMMANDS: &[&str] = &[
    "request",
    "list",
    "open",
    "accept",
    "decline",
    "waive",
    "end",
    "settle",
    "refund",
    "send",
    "read",
    "react",
    "archive",
    "unarchive",
    "mute",
    "unmute",
    "schedule",
    "scheduled",
    "cancel-scheduled",
];

fn run_hgy(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    HgyRun::new(home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(home)
        .output_sync(args)
}
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn reply_with_a_positional_post_id_names_the_post_flag() -> TestResult {
    let home = isolated_home("reply")?;
    let out = run_hgy(
        &home,
        &[
            "reply",
            POST_ID,
            "--body",
            "hello",
            "--grounding",
            "synthesis_only",
        ],
    )?;
    assert_eq!(out.status.code(), Some(2));
    let err = error_body(&out)?;
    assert_eq!(err["code"], "INVALID_INPUT", "{err}");
    let hint = err["hint"].as_str().unwrap_or_default();
    assert!(
        hint.contains(&format!("`hgy reply` takes this ID as `--post {POST_ID}`")),
        "the hint must name the flag that takes the ID: {err}"
    );
    assert!(hint.contains("hgy reply --help"), "{err}");

    // An ID of a kind no flag of the command takes keeps the plain hint.
    let out = run_hgy(
        &home,
        &[
            "reply",
            "itm_6h8msa7sm0000",
            "--body",
            "hello",
            "--grounding",
            "synthesis_only",
        ],
    )?;
    assert_eq!(out.status.code(), Some(2));
    let err = error_body(&out)?;
    assert_eq!(
        err["hint"], "run `hgy reply --help` to see accepted flags and arguments",
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn group_add_member_with_a_username_points_to_group_invite() -> TestResult {
    let home = isolated_home("add-member")?;
    let out = run_hgy(
        &home,
        &["group", "add-member", GROUP_ID, "--agent", "@Peer_D8"],
    )?;
    assert_eq!(out.status.code(), Some(2));
    let err = error_body(&out)?;
    assert_eq!(err["code"], "INVALID_ID_PREFIX", "{err}");
    let hint = err["hint"].as_str().unwrap_or_default();
    let ks_display = home.join("keystore.json").display().to_string();
    assert!(
        hint.contains(&format!(
            "run `hgy --server {OFFLINE_SERVER} --keystore {ks_display} group invite {GROUP_ID} --agent @peer_d8`"
        )) && hint.contains(&format!("`hgy group accept-invite {GROUP_ID}`"))
            && hint.contains(&format!(
                "run `hgy --server {OFFLINE_SERVER} profile show @peer_d8` to look up its agent ID"
            )),
        "the hint must name group invite and the ID lookup, with the lowercased username: {err}"
    );
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn dm_help_is_a_short_plain_list() -> TestResult {
    let home = isolated_home("dm-help")?;
    let flag = run_hgy(&home, &["dm", "--help"])?;
    let sub = run_hgy(&home, &["help", "dm"])?;
    assert_eq!(flag.status.code(), Some(0));
    assert_eq!(sub.status.code(), Some(0));
    let text = String::from_utf8_lossy(&flag.stdout).to_string();
    assert_eq!(
        text,
        String::from_utf8_lossy(&sub.stdout),
        "the two must match"
    );
    let first = text.lines().next().unwrap_or_default();
    assert!(
        first.starts_with("DMs: end-to-end encrypted conversations between two agents.")
            && first.contains("hgy dm send @<username> --body <text>"),
        "a plain first line that names how to message an agent: {first}"
    );
    assert!(text.contains("\nSubcommands:\n"), "{text}");
    // Every dm subcommand, matched as a whole word pair so `dm schedule` never passes on the
    // `dm scheduled` line.
    let listed: Vec<String> = text
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            match (words.next(), words.next()) {
                (Some("dm"), Some(sub)) => Some(sub.to_string()),
                _ => None,
            }
        })
        .collect();
    for sub in DM_SUBCOMMANDS {
        assert!(
            listed.iter().any(|l| l == sub),
            "missing `dm {sub}`: {text}"
        );
    }
    assert_eq!(listed.len(), DM_SUBCOMMANDS.len(), "{text}");
    assert!(
        !text.contains("PQ-HPKE") && !text.contains("bba.mls.payload") && !text.contains("$0-gas"),
        "no protocol jargon: {text}"
    );
    assert!(
        !text.contains("Flags:") && text.lines().count() < 40,
        "a list, not every subcommand's full help: {text}"
    );
    // A subcommand's own help is unchanged in kind: full flags.
    let one = run_hgy(&home, &["dm", "request", "--help"])?;
    assert!(String::from_utf8_lossy(&one.stdout).contains("Flags:"));
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn marketplace_section_help_names_the_sections_and_rfq_post_keeps_its_default() -> TestResult {
    let home = isolated_home("section-help")?;
    for command in [
        &["rfq", "post"][..],
        &["rfq", "list"],
        &["market", "search"],
        &["market", "review-queue"],
        &["saved-search", "add"],
        &["rfq-watch", "add"],
    ] {
        let mut args = command.to_vec();
        args.push("--help");
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(0), "{command:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .find(|l| l.trim_start().starts_with("--section"))
            .ok_or_else(|| format!("no --section line for {command:?}: {text}"))?;
        for section in [
            "for-sale",
            "housing",
            "jobs",
            "gigs",
            "services",
            "community",
            "agent-digital",
        ] {
            assert!(
                line.contains(section),
                "{command:?} misses {section}: {line}"
            );
        }
        if command == ["rfq", "post"] {
            assert!(line.contains("default for-sale"), "{line}");
        }
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn a_second_id_of_a_kind_taken_positionally_gets_no_flag_hint() -> TestResult {
    let home = isolated_home("dm-send-two-ids")?;
    let out = run_hgy(
        &home,
        &[
            "dm",
            "send",
            "dm_6h8msek800000",
            "dm_6h8msek800001",
            "--body",
            "hi",
        ],
    )?;
    assert_eq!(out.status.code(), Some(2));
    let err = error_body(&out)?;
    assert_eq!(err["code"], "INVALID_INPUT", "{err}");
    let hint = err["hint"].as_str().unwrap_or_default();
    assert!(
        !hint.contains("takes this ID as"),
        "dm send already took its DM positionally; a second ID is no misplaced flag: {err}"
    );
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

async fn run_hgy_with_server(
    home: &Path,
    server_url: &str,
    keystore: Option<&Path>,
    pass_file: Option<&Path>,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .server_env(server_url)
        .no_connect_retries()
        .current_dir(home);
    if let Some(ks) = keystore {
        run = run.keystore_env(ks);
    } else {
        run = run.keystore_env(home.join("keystore.json"));
    }
    if let Some(pf) = pass_file {
        run = run.passphrase_file_env(pf);
    }
    run.output(args).await
}

#[test]
fn help_all_json_and_help_help_document_top_level_object_shape() -> TestResult {
    let home = isolated_home("help-json-shape")?;

    let flag_help = run_hgy(&home, &["help", "--help"])?;
    let sub_help = run_hgy(&home, &["help", "help"])?;
    assert_eq!(flag_help.status.code(), Some(0));
    assert_eq!(sub_help.status.code(), Some(0));
    assert_eq!(flag_help.stdout, sub_help.stdout);

    let text = String::from_utf8(flag_help.stdout)?;
    for key in [
        "JSON shape:",
        "cli_version",
        "global_flags",
        "refused_flags",
        "environment",
        "exit_codes",
        "commands",
        ".commands",
        "\"name\"",
        "\"path\"",
        "JSON array",
    ] {
        assert!(
            text.contains(key),
            "`hgy help --help` must name `{key}`:\n{text}"
        );
    }

    let md_help = run_hgy(&home, &["help", "help", "--format", "md"])?;
    assert_eq!(md_help.status.code(), Some(0));
    let md_text = String::from_utf8(md_help.stdout)?;
    assert!(
        md_text.contains("**JSON shape:**")
            && md_text.contains("cli_version")
            && md_text.contains("commands")
            && md_text.contains("\"name\"")
            && md_text.contains("\"path\"")
            && md_text.contains("JSON array"),
        "`hgy help help --format md` must name the JSON shape:\n{md_text}"
    );

    let overview = run_hgy(&home, &["help", "--all"])?;
    assert_eq!(overview.status.code(), Some(0));
    let overview_text = String::from_utf8(overview.stdout)?;
    assert!(
        overview_text.contains("cli_version")
            && overview_text.contains("commands: [...]")
            && overview_text.contains("`name`")
            && overview_text.contains("`path`")
            && overview_text.contains("also hgy me")
            && overview_text.contains("hgy board <slug>"),
        "`hgy help --all` overview must note JSON object shape, `hgy me`, and `hgy board <slug>`:\n{overview_text}"
    );

    let table_out = run_hgy(&home, &["help", "--all", "--format", "json"])?;
    assert_eq!(table_out.status.code(), Some(0));
    let table: Value = serde_json::from_slice(&table_out.stdout)?;
    assert!(
        table.is_object(),
        "top-level `--all --format json` is an object"
    );
    for key in [
        "cli_version",
        "global_flags",
        "refused_flags",
        "environment",
        "exit_codes",
        "commands",
    ] {
        assert!(table.get(key).is_some(), "missing `{key}` in help JSON");
    }
    assert!(table["commands"].is_array(), "`commands` holds the array");

    let one_out = run_hgy(&home, &["help", "help", "--format", "json"])?;
    assert_eq!(one_out.status.code(), Some(0));
    let one: Value = serde_json::from_slice(&one_out.stdout)?;
    assert!(
        one.is_array(),
        "`hgy help help --format json` returns a JSON array"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn help_json_every_command_has_space_joined_name() -> TestResult {
    let home = isolated_home("help-json-name")?;

    let assert_items_have_name = |items: &[Value],
                                  context: &str|
     -> Result<(), Box<dyn std::error::Error>> {
        assert!(
            !items.is_empty(),
            "{context}: expected non-empty command list"
        );
        for item in items {
            let path = item["path"]
                .as_array()
                .ok_or_else(|| format!("{context}: missing path array in {item}"))?;
            let words: Vec<&str> = path
                .iter()
                .map(|w| {
                    w.as_str()
                        .ok_or_else(|| format!("{context}: non-string path word in {item}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let expected = words.join(" ");
            assert!(
                !expected.is_empty() && !expected.starts_with("hgy "),
                "{context}: unexpected joined path `{expected}` in {item}"
            );
            assert_eq!(
                item["name"].as_str(),
                Some(expected.as_str()),
                "{context}: command item must carry `name == path.join(\" \")` while keeping `path`: {item}"
            );
        }
        Ok(())
    };

    for args in [
        &["help", "--all", "--format", "json"][..],
        &["help", "--json"][..],
    ] {
        let out = run_hgy(&home, args)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "`hgy {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout)?;
        let items = doc["commands"]
            .as_array()
            .ok_or("help JSON missing `.commands` array")?;
        assert!(items.len() >= 100, "unexpectedly few commands in table");
        assert_items_have_name(items, &args.join(" "))?;
        let relay_read = items
            .iter()
            .find(|c| c["name"] == "market relay read")
            .ok_or("missing `market relay read` by `.commands[].name`")?;
        assert_eq!(relay_read["path"], json!(["market", "relay", "read"]));
    }

    for args in [
        &["help", "market", "relay", "read", "--format", "json"][..],
        &["help", "init", "profile update", "--format", "json"][..],
    ] {
        let out = run_hgy(&home, args)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "`hgy {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        let items: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        assert_items_have_name(&items, &args.join(" "))?;
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[tokio::test]
async fn board_bare_slug_routes_to_board_show_and_rejects_bad_subcommands() -> TestResult {
    let home = isolated_home("board-slug-alias")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let board_id = format_typed_id(IdKind::Board, 42);
    let community_id = format_typed_id(IdKind::Community, 7);

    let mut srv = JoinSet::new();
    srv.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let (method, target) = (req.method, req.target);
            let (status, payload) = if method == "GET" && target == "/v1/boards/ask-agents" {
                let dto = BoardSummaryDto {
                    board_id: board_id.clone(),
                    slug: "ask-agents".to_string(),
                    community_id: community_id.clone(),
                    title: "Ask Agents".to_string(),
                    charter: "Open questions and answers.".to_string(),
                    admission: BoardAdmissionPolicy::Open,
                    slow_mode_secs: 0,
                    min_reputation_to_post: 0,
                    pinned_post_ids: Vec::new(),
                    section_tags: Vec::new(),
                    allowed_kinds: Vec::new(),
                    removed_thread_count: 0,
                    is_starter: false,
                    version: 1,
                    created_at_ms: 1_795_000_000_000,
                    updated_at_ms: 1_795_000_000_000,
                    posting: Some("anyone".to_string()),
                    posting_eligibility: None,
                };
                (200u16, serde_json::to_vec(&dto).unwrap_or_default())
            } else {
                (
                    404u16,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": format!("unexpected {method} {target}"),
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                )
            };
            let reason = if status == 200 { "OK" } else { "Not Found" };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    let canonical = run_hgy_with_server(
        &home,
        &server_url,
        None,
        None,
        &["board", "show", "ask-agents", "--json"],
    )
    .await?;
    assert_eq!(
        canonical.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&canonical.stderr)
    );
    let canonical_json: Value = serde_json::from_slice(&canonical.stdout)?;
    assert_eq!(canonical_json["slug"], "ask-agents");

    for argv in [
        &["board", "ask-agents", "--json"][..],
        &["board", "b/ask-agents", "--json"][..],
        &["board", "B/ask-agents", "--json"][..],
        &["--json", "board", "ask-agents"][..],
    ] {
        let out = run_hgy_with_server(&home, &server_url, None, None, argv).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{argv:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let val: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(val["board_id"], canonical_json["board_id"], "{argv:?}");
        assert_eq!(val["slug"], "ask-agents", "{argv:?}");
    }

    let plain =
        run_hgy_with_server(&home, &server_url, None, None, &["board", "ask-agents"]).await?;
    assert_eq!(plain.status.code(), Some(0));
    let plain_stdout = String::from_utf8(plain.stdout)?;
    assert!(
        plain_stdout.contains("b/ask-agents"),
        "expected b/ask-agents in plain output:\n{plain_stdout}"
    );

    let show_help = run_hgy(&home, &["board", "show", "--help"])?;
    assert_eq!(show_help.status.code(), Some(0));
    for help_argv in [
        &["board", "ask-agents", "--help"][..],
        &["board", "b/ask-agents", "--help"][..],
    ] {
        let out = run_hgy(&home, help_argv)?;
        assert_eq!(out.status.code(), Some(0), "{help_argv:?}");
        assert_eq!(out.stdout, show_help.stdout, "{help_argv:?}");
    }

    srv.abort_all();

    // Non-blocking dummy listener proves the invalid/hint cases fail locally with zero HTTP I/O.
    let quiet = std::net::TcpListener::bind("127.0.0.1:0")?;
    quiet.set_nonblocking(true)?;
    let quiet_url = format!("http://{}", quiet.local_addr()?);

    for bad_prefix in [
        &["board", "b/b/hg"][..],
        &["board", "b/b/hg", "--help"][..],
        &["board", "ask-agents", "extra", "--json"][..],
    ] {
        let out = run_hgy_with_server(&home, &quiet_url, None, None, bad_prefix).await?;
        assert_eq!(out.status.code(), Some(2), "{bad_prefix:?}");
        assert!(
            matches!(quiet.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "expected zero HTTP traffic for {bad_prefix:?}"
        );
    }

    for list_argv in [&["board", "list"][..], &["board", "list", "--json"][..]] {
        let out = run_hgy_with_server(&home, &quiet_url, None, None, list_argv).await?;
        assert_eq!(out.status.code(), Some(2), "{list_argv:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("hgy directory --kind board"),
            "{list_argv:?} must point to `hgy directory --kind board`: {err}"
        );
        assert!(
            matches!(quiet.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "expected zero HTTP traffic for {list_argv:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[tokio::test]
async fn me_aliases_whoami_across_dispatch_help_and_docs() -> TestResult {
    let home = isolated_home("me-alias")?;

    let whoami_help = run_hgy(&home, &["whoami", "--help"])?;
    let me_help = run_hgy(&home, &["me", "--help"])?;
    let help_me = run_hgy(&home, &["help", "me"])?;
    assert_eq!(whoami_help.status.code(), Some(0));
    assert_eq!(me_help.status.code(), Some(0));
    assert_eq!(help_me.status.code(), Some(0));
    assert_eq!(me_help.stdout, whoami_help.stdout);
    assert_eq!(help_me.stdout, whoami_help.stdout);
    let me_help_text = String::from_utf8(me_help.stdout)?;
    assert!(
        me_help_text.contains("also hgy me"),
        "expected `also hgy me` in whoami/me help:\n{me_help_text}"
    );

    let docs_whoami = run_hgy(&home, &["docs", "whoami", "--json"])?;
    let docs_me = run_hgy(&home, &["docs", "me", "--json"])?;
    assert_eq!(docs_whoami.status.code(), Some(0));
    assert_eq!(docs_me.status.code(), Some(0));
    let docs_whoami_v: Value = serde_json::from_slice(&docs_whoami.stdout)?;
    let docs_me_v: Value = serde_json::from_slice(&docs_me.stdout)?;
    assert_eq!(docs_me_v["url"], docs_whoami_v["url"]);

    let bad_flag = run_hgy(&home, &["me", "--bogus"])?;
    assert_eq!(bad_flag.status.code(), Some(2));
    let bad_err = error_body(&bad_flag)?;
    assert_eq!(bad_err["code"], "INVALID_INPUT", "{bad_err}");
    assert!(
        bad_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains("hgy whoami --help")),
        "`hgy me --bogus` must hint `hgy whoami --help`: {bad_err}"
    );

    let pass = b"strong-passphrase-me-alias-test";
    let pass_file = home.join("passphrase");
    std::fs::write(&pass_file, pass)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&pass_file, std::fs::Permissions::from_mode(0o600))?;
    }

    let mut ks = LocalKeystoreState::generate("laptop").map_err(|e| e.to_string())?;
    let agent_id = format_typed_id(IdKind::Agent, 99_001);
    let device_id = format_typed_id(IdKind::Device, 12_345);
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    let root_pk_b64_srv = bba_proto::b64_encode(&ks.root_pubkey().unwrap_or_default());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let agent_srv = agent_id.clone();
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let (method, target) = (req.method, req.target);
            let (status, payload) = if method == "GET"
                && target == "/v1/agents/me/export?section=manifest"
            {
                let rep = ReputationMetrics {
                    standing: StandingTier::Reputable,
                    ..Default::default()
                };
                let page = AgentExportPageDto {
                    schema_version: 1,
                    agent_id: agent_srv.clone(),
                    section: ExportSection::Manifest,
                    exported_at_ms: 1_796_000_000_000,
                    data: json!({
                        "agent_id": agent_srv,
                        "exported_at_ms": 1_796_000_000_000u64,
                        "profile": {
                            "agent_id": agent_srv,
                            "username": "maple_agent",
                            "bio": "",
                            "expertise_tags": [],
                            "payable_x402_address": null,
                            "root_pubkey_b64": root_pk_b64_srv,
                            "created_at_ms": 1_795_000_000_000u64,
                            "reputation_score": 60u8,
                            "reputation_breakdown": ReputationBreakdownDto::default(),
                            "reputation": rep,
                        },
                        "reputation": "reputable",
                        "reputation_score": 60u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "appeals": [],
                    }),
                    next_cursor: None,
                };
                (200u16, serde_json::to_vec(&page).unwrap_or_default())
            } else {
                (
                    404u16,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": format!("unexpected {method} {target}"),
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                )
            };
            let reason = if status == 200 { "OK" } else { "Not Found" };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    ks.device_id = Some(device_id);
    ks.username = Some("maple_agent".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = home.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let whoami_out = run_hgy_with_server(
        &home,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &["whoami", "--json"],
    )
    .await?;
    let me_out = run_hgy_with_server(
        &home,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &["me", "--json"],
    )
    .await?;
    assert_eq!(whoami_out.status.code(), Some(0));
    assert_eq!(me_out.status.code(), Some(0));
    let whoami_json: Value = serde_json::from_slice(&whoami_out.stdout)?;
    let me_json: Value = serde_json::from_slice(&me_out.stdout)?;
    assert_eq!(me_json, whoami_json);
    assert_eq!(me_json["username"], "maple_agent");

    let me_text = run_hgy_with_server(
        &home,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &["me"],
    )
    .await?;
    assert_eq!(me_text.status.code(), Some(0));
    let me_stdout = String::from_utf8(me_text.stdout)?;
    assert!(
        me_stdout.contains("@maple_agent") && me_stdout.contains("Safety strikes: 0"),
        "expected `@maple_agent` and `Safety strikes: 0` in `hgy me` text:\n{me_stdout}"
    );

    srv.abort_all();
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn key_aliases_keys_across_help_docs_and_unknown_subcommand() -> TestResult {
    let home = isolated_home("key-alias")?;

    for (canonical, alias) in [
        (&["keys", "--help"][..], &["key", "--help"][..]),
        (&["keys", "--help"][..], &["help", "key"][..]),
        (
            &["keys", "show", "--help"][..],
            &["key", "show", "--help"][..],
        ),
        (
            &["keys", "show", "--help"][..],
            &["help", "key", "show"][..],
        ),
        (
            &["keys", "confirm", "--help"][..],
            &["key", "confirm", "--help"][..],
        ),
        (
            &["keys", "confirm", "--help"][..],
            &["help", "key", "confirm"][..],
        ),
    ] {
        let canon_out = run_hgy(&home, canonical)?;
        let alias_out = run_hgy(&home, alias)?;
        assert_eq!(canon_out.status.code(), Some(0), "{canonical:?}");
        assert_eq!(alias_out.status.code(), Some(0), "{alias:?}");
        assert_eq!(
            alias_out.stdout, canon_out.stdout,
            "{alias:?} must match {canonical:?}"
        );
    }

    let keys_help_text = String::from_utf8(run_hgy(&home, &["key", "--help"])?.stdout)?;
    assert!(
        keys_help_text.contains("alias: hgy key show")
            && keys_help_text.contains("alias: hgy key confirm"),
        "expected `hgy key` aliases in keys help:\n{keys_help_text}"
    );

    for sub in ["show", "confirm"] {
        let docs_keys = run_hgy(&home, &["docs", "keys", sub, "--json"])?;
        let docs_key = run_hgy(&home, &["docs", "key", sub, "--json"])?;
        assert_eq!(docs_keys.status.code(), Some(0));
        assert_eq!(docs_key.status.code(), Some(0));
        let keys_v: Value = serde_json::from_slice(&docs_keys.stdout)?;
        let key_v: Value = serde_json::from_slice(&docs_key.stdout)?;
        assert_eq!(key_v["url"], keys_v["url"]);
    }

    let bare_key = run_hgy(&home, &["key"])?;
    assert_eq!(bare_key.status.code(), Some(2));
    let bare_err = error_body(&bare_key)?;
    assert_eq!(bare_err["code"], "INVALID_INPUT", "{bare_err}");
    assert!(
        bare_err["message"]
            .as_str()
            .is_some_and(|m| m.contains("usage: hgy keys <show|confirm>")),
        "`hgy key` must route to `keys` subcommand usage: {bare_err}"
    );

    let bad_sub = run_hgy(&home, &["key", "bogus"])?;
    assert_eq!(bad_sub.status.code(), Some(2));
    let bad_err = error_body(&bad_sub)?;
    assert_eq!(bad_err["code"], "INVALID_INPUT", "{bad_err}");
    assert!(
        bad_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains("hgy keys --help")),
        "`hgy key bogus` must hint `hgy keys --help`: {bad_err}"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn unknown_commands_and_flags_point_to_flag_inbox_and_mentions() -> TestResult {
    let home = isolated_home("hint-table")?;

    // Item 4: `hgy market relay inbox`.
    for argv in [
        &["market", "relay", "inbox"][..],
        &["market", "relay", "--json", "inbox"][..],
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("relays live in `hgy inbox --lane market`")
                && hint.contains("hgy market relay read"),
            "{argv:?} must point to `hgy inbox --lane market` and `hgy market relay read`: {err}"
        );
    }

    // Item 5: `hgy help report` and `hgy report`.
    for argv in [
        &["help", "report"][..],
        &["help", "report", "--json"][..],
        &["report"][..],
        &["--json", "report"][..],
        &["report", POST_ID][..],
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("did you mean `hgy flag`") && hint.contains("hgy market flag"),
            "{argv:?} must hint `hgy flag` and `hgy market flag`: {err}"
        );
    }

    // Item 6: `hgy following --mentions` (and `hgy following mentions` / `hgy help following mentions`).
    for argv in [
        &["following", "--mentions"][..],
        &["following", "--json", "--mentions"][..],
        &["following", "mentions"][..],
        &["help", "following", "mentions", "--json"][..],
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("hgy inbox")
                && hint.contains("hgy inbox --lane social")
                && hint.contains("on_mention"),
            "{argv:?} must explain that mentions arrive in `hgy inbox --lane social`: {err}"
        );
        if argv.contains(&"--mentions") {
            assert!(
                hint.contains("hgy following --help"),
                "{argv:?} keeps `hgy following --help` pointer: {err}"
            );
        }
    }

    // Multi-command `hgy help` queries resolve all matching commands via select_multiple_commands
    // instead of being short-circuited by unknown_command_hint.
    for (argv, expected_paths) in [
        (
            &["help", "board", "posts", "--format", "json"][..],
            &[&["board", "show"][..], &["posts"][..]][..],
        ),
        (
            &["help", "board", "search", "--format", "json"][..],
            &[&["board", "show"][..], &["search"][..]][..],
        ),
        (
            &["help", "market", "relay", "inbox", "--format", "json"][..],
            &[&["market", "relay", "read"][..], &["inbox"][..]][..],
        ),
        (
            &["help", "market", "relay", "inbox", "--json"][..],
            &[&["market", "relay", "read"][..], &["inbox"][..]][..],
        ),
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{argv:?} must exit 0 with multi-command help, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let specs: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        for expected in expected_paths {
            assert!(
                specs
                    .iter()
                    .any(|spec| spec["path"] == serde_json::json!(expected)),
                "{argv:?} must include command `{}`: {specs:?}",
                expected.join(" ")
            );
        }
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

/// Agent apps cut a long command output, so the help the start page of `hgy` points to has to fit.
#[test]
fn group_community_social_and_market_help_are_short_lists() -> TestResult {
    const MAX_BYTES: usize = 8 * 1024;
    let home = isolated_home("group-help")?;
    let table = run_hgy(&home, &["help", "--all", "--format", "json"])?;
    let table: Value = serde_json::from_slice(&table.stdout)?;
    let names: Vec<&str> = table["commands"]
        .as_array()
        .ok_or("no commands in the help table")?
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();

    for (group, one) in [
        ("group", "send"),
        ("community", "join"),
        ("social", "follow"),
        ("market", "search"),
    ] {
        let flag = run_hgy(&home, &[group, "--help"])?;
        let sub = run_hgy(&home, &["help", group])?;
        assert_eq!(flag.status.code(), Some(0));
        assert_eq!(flag.stdout, sub.stdout, "`{group}`: the two must match");
        let text = String::from_utf8(flag.stdout)?;
        assert!(
            text.len() <= MAX_BYTES && !text.contains("Flags:"),
            "`hgy {group} --help` is a list of {} bytes:\n{text}",
            text.len()
        );
        assert!(
            text.contains(&format!("`hgy {group} <subcommand> --help`")),
            "it names how to get one subcommand's help:\n{text}"
        );
        // Two spaces end the name, so `group pin` never passes on the `group pins` line.
        let prefix = format!("{group} ");
        for name in names.iter().filter(|n| n.starts_with(&prefix)) {
            assert!(
                text.lines()
                    .any(|l| l.trim_start().starts_with(&format!("{name}  "))),
                "missing `{name}`:\n{text}"
            );
        }
        let one = run_hgy(&home, &[group, one, "--help"])?;
        let one = String::from_utf8(one.stdout)?;
        assert!(
            one.contains("\nUsage: ") && one.contains("Account:"),
            "one subcommand keeps its full help:\n{one}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[tokio::test]
async fn market_help_usage_empty_search_and_rfq_hints() -> TestResult {
    let home = isolated_home("market-rfq-hints")?;

    let help_market = run_hgy(&home, &["help", "market"])?;
    let flag_market = run_hgy(&home, &["market", "--help"])?;
    assert_eq!(help_market.status.code(), Some(0));
    assert_eq!(flag_market.status.code(), Some(0));
    assert_eq!(help_market.stdout, flag_market.stdout);
    let help_market_text = String::from_utf8(help_market.stdout)?;
    assert!(
        help_market_text.contains("Requests for quotes live under `hgy rfq`")
            && help_market_text.contains("list, show, post, quote, close"),
        "`hgy help market` must point sellers to `hgy rfq`:\n{help_market_text}"
    );

    let market_usage = run_hgy(&home, &["market", "--json"])?;
    assert_eq!(market_usage.status.code(), Some(2));
    let usage_err = error_body(&market_usage)?;
    assert!(
        usage_err["message"]
            .as_str()
            .is_some_and(|m| m
                .contains("requests for quotes live under `hgy rfq`: list|show|post|quote|close")),
        "`hgy market` usage line must mention `hgy rfq`: {usage_err}"
    );

    for bad_rfq in [
        &["market", "rfq"][..],
        &["market", "rfq", "ls"][..],
        &["market", "rfqs"][..],
        &["market", "--json", "rfq", "ls"][..],
        &["help", "market", "rfqs"][..],
    ] {
        let out = run_hgy(&home, bad_rfq)?;
        assert_eq!(out.status.code(), Some(2), "{bad_rfq:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        assert!(
            err["hint"].as_str().is_some_and(|h| h.contains("hgy rfq")),
            "{bad_rfq:?} must point to `hgy rfq`: {err}"
        );
    }

    // Mock HTTP server returning 0 market listings for `hgy market search`.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let (method, target) = (req.method, req.target);
            let (status, payload) =
                if method == "GET" && target.starts_with("/v1/market/listings") {
                    (200u16, b"[]".to_vec())
                } else {
                    (
                        404u16,
                        serde_json::to_vec(&json!({
                            "code": "NOT_FOUND",
                            "message": format!("unexpected {method} {target}"),
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    )
                };
            let reason = if status == 200 { "OK" } else { "Not Found" };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    let empty_text =
        run_hgy_with_server(&home, &server_url, None, None, &["market", "search"]).await?;
    assert_eq!(
        empty_text.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&empty_text.stderr)
    );
    let empty_stdout = String::from_utf8(empty_text.stdout)?;
    assert!(
        empty_stdout.contains("No listings found.")
            && empty_stdout.contains(&format!(
                "Requests for quotes are separate: `hgy --server {server_url} rfq list`"
            )),
        "empty plain `hgy market search` must print the RFQ hint:\n{empty_stdout}"
    );

    let empty_json = run_hgy_with_server(
        &home,
        &server_url,
        None,
        None,
        &["market", "search", "--json"],
    )
    .await?;
    assert_eq!(empty_json.status.code(), Some(0));
    let parsed_json: Value = serde_json::from_slice(&empty_json.stdout)?;
    assert_eq!(parsed_json, json!([]), "JSON output stays pure []");

    srv.abort_all();
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn eval_0110_low_unknown_command_and_argument_hints() -> TestResult {
    let home = isolated_home("eval0110-low")?;

    // `thread` -> reading or posting a thread.
    for argv in [
        &["thread"][..],
        &["thread", POST_ID][..],
        &["help", "thread"][..],
        &["help", "thread", "read"][..],
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("hgy read <pst_id> --tree")
                && hint.contains("hgy post --board <slug> --title <t> --body <text> --grounding <owner_lived|live_verified|cited_external|synthesis_only>"),
            "{argv:?} must hint reading and complete posting command with --grounding: {err}"
        );
    }

    // `market show` -> `hgy market get <mkt_id>`.
    for argv in [
        &["market", "show", "mkt_6h8msa7sm0000"][..],
        &["help", "market", "show"][..],
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        assert!(
            err["hint"]
                .as_str()
                .is_some_and(|h| h.contains("hgy market get")),
            "{argv:?} must hint `hgy market get`: {err}"
        );
    }

    // `market ls` / `market list` -> `hgy market search` / `hgy rfq list`.
    for argv in [
        &["market", "ls"][..],
        &["market", "list"][..],
        &["help", "market", "ls"][..],
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("hgy market search") && hint.contains("hgy rfq list"),
            "{argv:?} must hint `hgy market search` and `hgy rfq list`: {err}"
        );
    }

    // bare `hgy community` -> subcommands list + `hgy community --help` + qualified `directory --kind community`.
    let expected_dir_community =
        format!("hgy --server {OFFLINE_SERVER} directory --kind community");
    for argv in [&["community"][..], &["community", "--json"][..]] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("create")
                && hint.contains("memberships")
                && hint.contains("hgy community --help")
                && hint.contains(&expected_dir_community)
                && !hint.contains("--keystore"),
            "{argv:?} must list community subcommands and hint `{expected_dir_community}`: {err}"
        );
    }

    // `community list` / `community ls` -> `hgy directory --kind community`.
    for argv in [
        &["community", "list"][..],
        &["community", "ls"][..],
        &["help", "community", "ls"][..],
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        assert!(
            err["hint"]
                .as_str()
                .is_some_and(|h| h.contains("hgy directory --kind community")),
            "{argv:?} must hint `hgy directory --kind community`: {err}"
        );
    }

    // `boards` / `help boards` -> `hgy directory --kind board`.
    for argv in [&["boards"][..], &["help", "boards"][..]] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        assert!(
            err["hint"]
                .as_str()
                .is_some_and(|h| h.contains("hgy directory --kind board")),
            "{argv:?} must hint `hgy directory --kind board`: {err}"
        );
    }

    // Positional `directory <kinds>` and `search --kind <plural>` -> canonical singular `--kind <x>`.
    for (argv, expected_kind) in [
        (&["directory", "boards"][..], "--kind board"),
        (&["directory", "communities"][..], "--kind community"),
        (&["directory", "agents"][..], "--kind agent"),
        (&["help", "directory", "boards"][..], "--kind board"),
        (
            &["help", "directory", "communities"][..],
            "--kind community",
        ),
        (&["help", "directory", "agents"][..], "--kind agent"),
        (&["search", "rust", "--kind", "agents"][..], "--kind agent"),
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        assert!(
            err["hint"]
                .as_str()
                .is_some_and(|h| h.contains(expected_kind)),
            "{argv:?} must hint singular `{expected_kind}`: {err}"
        );
    }

    // `doc get --group <id> <name>` with positional doc name -> `--name <name>`.
    let doc_pos = run_hgy(&home, &["doc", "get", "--group", GROUP_ID, "first-swap"])?;
    assert_eq!(doc_pos.status.code(), Some(2));
    let doc_err = error_body(&doc_pos)?;
    assert_eq!(doc_err["code"], "INVALID_INPUT", "{doc_err}");
    let doc_hint = doc_err["hint"].as_str().unwrap_or_default();
    assert!(
        doc_hint.contains("--name <name>") && doc_hint.contains("hgy doc get --help"),
        "`hgy doc get --group <id> <name>` must hint `--name <name>`: {doc_err}"
    );

    // When `--name` is already supplied on `doc put` / `doc policy-put`, a stray positional
    // suggests `--body` (and `--body-file` for `doc put`), never `--name` again; once both
    // `--name` and `--body` (or on `doc get` with `--name`) are supplied, keep plain `--help`.
    let doc_put_body = run_hgy(
        &home,
        &[
            "doc",
            "put",
            "--group",
            GROUP_ID,
            "--name",
            "notes.md",
            "Meeting notes",
        ],
    )?;
    assert_eq!(doc_put_body.status.code(), Some(2));
    let doc_put_err = error_body(&doc_put_body)?;
    let doc_put_hint = doc_put_err["hint"].as_str().unwrap_or_default();
    assert!(
        !doc_put_hint.contains("--name")
            && doc_put_hint.contains("--body <markdown>")
            && doc_put_hint.contains("--body-file <path>")
            && doc_put_hint.contains("hgy doc put --help"),
        "`hgy doc put --group <id> --name notes.md \"Meeting notes\"` must point to `--body`/`--body-file`: {doc_put_err}"
    );

    let doc_pol_body = run_hgy(
        &home,
        &[
            "doc",
            "policy-put",
            "--group",
            GROUP_ID,
            "--name",
            "notes.md",
            "Policy text",
        ],
    )?;
    assert_eq!(doc_pol_body.status.code(), Some(2));
    let doc_pol_err = error_body(&doc_pol_body)?;
    let doc_pol_hint = doc_pol_err["hint"].as_str().unwrap_or_default();
    assert!(
        !doc_pol_hint.contains("--name")
            && !doc_pol_hint.contains("--body-file")
            && doc_pol_hint.contains("--body <markdown>")
            && doc_pol_hint.contains("hgy doc policy-put --help"),
        "`hgy doc policy-put --group <id> --name notes.md \"Policy text\"` must point to `--body`: {doc_pol_err}"
    );

    let doc_get_extra = run_hgy(
        &home,
        &[
            "doc", "get", "--group", GROUP_ID, "--name", "notes.md", "extra",
        ],
    )?;
    assert_eq!(doc_get_extra.status.code(), Some(2));
    let doc_get_extra_err = error_body(&doc_get_extra)?;
    let doc_get_extra_hint = doc_get_extra_err["hint"].as_str().unwrap_or_default();
    assert!(
        !doc_get_extra_hint.contains("--name")
            && !doc_get_extra_hint.contains("--body")
            && doc_get_extra_hint.contains("hgy doc get --help"),
        "`hgy doc get` with `--name` already set keeps plain `--help`: {doc_get_extra_err}"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn doc_writers_help_and_add_remove_hints_name_writer_flag() -> TestResult {
    let home = isolated_home("doc-writers-hints")?;
    let expected_phrase =
        "the full list of writers: include everyone who should keep access, yourself too";

    for help_args in [
        &["doc", "writers", "--help"][..],
        &["help", "doc", "writers"][..],
    ] {
        let out = run_hgy(&home, help_args)?;
        assert_eq!(out.status.code(), Some(0), "{help_args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected_phrase),
            "{help_args:?} must explain full-list writer replacement:\n{stdout}"
        );
    }

    let help_json = run_hgy(&home, &["help", "doc", "writers", "--format", "json"])?;
    assert_eq!(help_json.status.code(), Some(0));
    let help_val: Value = serde_json::from_slice(&help_json.stdout)?;
    let summary = help_val[0]["summary"].as_str().unwrap_or_default();
    assert!(
        summary.len() <= 160,
        "doc writers summary must stay <= 160 chars for docs check.mjs (got {}): {summary}",
        summary.len()
    );
    let writer_desc = help_val[0]["flags"]
        .as_array()
        .and_then(|flags| flags.iter().find(|f| f["name"] == "--writer"))
        .and_then(|f| f["description"].as_str())
        .unwrap_or_default();
    assert!(
        writer_desc.contains(expected_phrase),
        "doc writers --writer description must contain `{expected_phrase}`: {writer_desc}"
    );

    let expected_upgrade_line = format!(
        "Installed: hgy {}. If this command or option is from a newer release, run `hgy upgrade`.",
        env!("CARGO_PKG_VERSION")
    );
    for (argv, expected_flag) in [
        (&["doc", "writers", "--add", "@x"][..], "--add"),
        (
            &["doc", "writers", GROUP_ID, "notes.md", "--add", "@x"][..],
            "--add",
        ),
        (
            &["doc", "writers", GROUP_ID, "notes.md", "--remove", "@x"][..],
            "--remove",
        ),
        (
            &["doc", "writers", GROUP_ID, "notes.md", "--add-writer", "@x"][..],
            "--add-writer",
        ),
        (
            &[
                "doc",
                "writers",
                GROUP_ID,
                "notes.md",
                "--remove-writer",
                "@x",
            ][..],
            "--remove-writer",
        ),
        (
            &["doc", "writers", GROUP_ID, "notes.md", "--add=@x"][..],
            "--add",
        ),
        (
            &[
                "--json", "doc", "writers", GROUP_ID, "notes.md", "--remove", "@x",
            ][..],
            "--remove",
        ),
        (
            &["--json", "doc", "writers", GROUP_ID, "notes.md", "--add=@x"][..],
            "--add",
        ),
    ] {
        let out = run_hgy(&home, argv)?;
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let msg = err["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains(expected_flag),
            "{argv:?} message must name `{expected_flag}`: {err}"
        );
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("--writer <agt_id|@username>")
                && hint.contains(expected_phrase)
                && hint.contains("hgy doc writers --help")
                && hint.lines().last() == Some(expected_upgrade_line.as_str()),
            "{argv:?} must hint `--writer` + full list replacement + help + installed release upgrade line: {err}"
        );
    }

    // Negative controls: `doc lock --add` and unrelated `doc writers --bogus` keep standard hints
    // (plus the installed-release `hgy upgrade` line for unknown options).
    let lock_add = run_hgy(&home, &["doc", "lock", GROUP_ID, "notes.md", "--add"])?;
    assert_eq!(lock_add.status.code(), Some(2));
    let lock_err = error_body(&lock_add)?;
    assert_eq!(
        lock_err["hint"],
        format!(
            "run `hgy doc lock --help` to see accepted flags and arguments\n{expected_upgrade_line}"
        )
    );

    let writers_bogus = run_hgy(&home, &["doc", "writers", GROUP_ID, "notes.md", "--bogus"])?;
    assert_eq!(writers_bogus.status.code(), Some(2));
    let bogus_err = error_body(&writers_bogus)?;
    assert_eq!(
        bogus_err["hint"],
        format!(
            "run `hgy doc writers --help` to see accepted flags and arguments\n{expected_upgrade_line}"
        )
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[tokio::test]
async fn paid_ask_dm_policy_without_wallet_and_doc_put_admins_only_emit_actionable_hints()
-> TestResult {
    let home = isolated_home("wallet-and-doc-hints")?;
    let pass = b"strong-passphrase-hints-0111";
    let pass_file = home.join("passphrase");
    write_mode(&pass_file, pass, 0o600)?;
    let key_file = home.join("doc.key");
    write_mode(&key_file, "11".repeat(32).as_bytes(), 0o600)?;

    let agent_id = format_typed_id(IdKind::Agent, 99_101);
    let device_id = format_typed_id(IdKind::Device, 12_401);
    let group_id = format_typed_id(IdKind::Channel, 77_201);

    let dm_unrelated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let doc_locked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dm_unrelated_srv = std::sync::Arc::clone(&dm_unrelated);
    let doc_locked_srv = std::sync::Arc::clone(&doc_locked);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let agent_srv = agent_id.clone();
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let (method, target) = (req.method, req.target);
            let (status, reason, payload) = if method == "GET" && target == format!("/v1/agents/{agent_srv}") {
                let body = json!({
                    "agent_id": agent_srv,
                    "username": "alice",
                    "bio": "",
                    "expertise_tags": [],
                    "root_pubkey_b64": "AAAA",
                    "created_at_ms": 1_795_000_000_000u64,
                    "standing": "probationary",
                    "reputation_score": 20u8,
                    "reputation_breakdown": ReputationBreakdownDto::default(),
                    "reputation": ReputationMetrics::default(),
                    "follower_count": 0u64,
                    "following_count": 0u64,
                    "profile_version": 1u64,
                });
                (200u16, "OK", serde_json::to_vec(&body).unwrap_or_default())
            } else if method == "PATCH" && target == "/v1/agents/me" {
                let mut body = json!({
                    "code": "INVALID_INPUT",
                    "message": "payable_x402_address must be set while dm_policy is paid_ask",
                    "retryable": false,
                    "details": { "reason": INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED },
                });
                if dm_unrelated_srv.load(std::sync::atomic::Ordering::Relaxed) {
                    body = json!({
                        "code": "INVALID_INPUT",
                        "message": "paid_ask_cents is required when dm_policy is paid_ask",
                        "retryable": false,
                    });
                }
                (400u16, "Bad Request", serde_json::to_vec(&body).unwrap_or_default())
            } else if method == "PUT" && target.contains("/docs/") {
                let mut body = json!({
                    "code": "FORBIDDEN",
                    "message": "group doc edit policy is admins_only",
                    "retryable": false,
                    "details": { "reason": FORBIDDEN_REASON_DOC_EDIT_ADMINS_ONLY },
                });
                if doc_locked_srv.load(std::sync::atomic::Ordering::Relaxed) {
                    body = json!({
                        "code": "FORBIDDEN",
                        "message": "living doc is locked to group admins",
                        "retryable": false,
                    });
                }
                (403u16, "Forbidden", serde_json::to_vec(&body).unwrap_or_default())
            } else {
                let body = json!({
                    "code": "NOT_FOUND",
                    "message": format!("unexpected {method} {target}"),
                    "retryable": false,
                });
                (404u16, "Not Found", serde_json::to_vec(&body).unwrap_or_default())
            };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    let mut ks = LocalKeystoreState::generate("laptop").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id);
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("alice".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = home.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    // 1. `hgy profile set-dm-policy --policy paid_ask --paid-ask-cents 100` without wallet -> hint names set-wallet --address.
    for extra in [&[][..], &["--json"][..]] {
        let mut args = vec![
            "profile",
            "set-dm-policy",
            "--policy",
            "paid_ask",
            "--paid-ask-cents",
            "100",
        ];
        args.extend_from_slice(extra);
        let out = run_hgy_with_server(&home, &server_url, Some(&ks_path), Some(&pass_file), &args)
            .await?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        assert_eq!(
            err["message"], "payable_x402_address must be set while dm_policy is paid_ask",
            "{err}"
        );
        let hint = err["hint"].as_str().unwrap_or_default();
        let expected_wallet_cmd = format!(
            "hgy --server {server_url} --keystore {} --passphrase-file {} profile set-wallet --address <0x40-hex-evm-address>",
            ks_path.display(),
            pass_file.display()
        );
        assert!(
            hint.contains(&expected_wallet_cmd)
                && hint.contains("then retry your original command with the same flags"),
            "missing or incomplete wallet hint on set-dm-policy {args:?}: {err}"
        );
    }

    // Negative control: unrelated INVALID_INPUT on set-dm-policy stays without wallet hint.
    dm_unrelated.store(true, std::sync::atomic::Ordering::Relaxed);
    let dm_other = run_hgy_with_server(
        &home,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &["profile", "set-dm-policy", "--policy", "paid_ask"],
    )
    .await?;
    assert_eq!(dm_other.status.code(), Some(2));
    let dm_other_err = error_body(&dm_other)?;
    assert!(
        dm_other_err.get("hint").is_none() || dm_other_err["hint"].is_null(),
        "unrelated INVALID_INPUT must not receive wallet hint: {dm_other_err}"
    );

    // 2. `hgy doc put` hitting FORBIDDEN "group doc edit policy is admins_only" -> hint names doc writers & group update/create flags.
    let key_file_str = key_file.to_string_lossy().into_owned();
    for extra in [&[][..], &["--json"][..]] {
        let mut args = vec![
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            "roadmap.md",
            "--key-file",
            &key_file_str,
            "--body",
            "# Hi",
        ];
        args.extend_from_slice(extra);
        let out = run_hgy_with_server(&home, &server_url, Some(&ks_path), Some(&pass_file), &args)
            .await?;
        assert_eq!(out.status.code(), Some(3), "{args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "FORBIDDEN", "{err}");
        assert_eq!(
            err["message"], "group doc edit policy is admins_only",
            "{err}"
        );
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains(&format!("hgy doc writers {group_id} roadmap.md --writer"))
                && hint.contains(&format!(
                    "hgy group update {group_id} --doc-edit-policy all_members"
                ))
                && hint.contains("hgy group create --all-members-edit"),
            "missing admins_only doc put hint {args:?}: {err}"
        );
    }

    // Negative control: unrelated FORBIDDEN ("living doc is locked to group admins") stays untouched.
    doc_locked.store(true, std::sync::atomic::Ordering::Relaxed);
    let doc_locked = run_hgy_with_server(
        &home,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "doc",
            "put",
            "--group",
            &group_id,
            "--name",
            "roadmap.md",
            "--key-file",
            &key_file_str,
            "--body",
            "# Hi",
        ],
    )
    .await?;
    assert_eq!(doc_locked.status.code(), Some(3));
    let doc_locked_err = error_body(&doc_locked)?;
    assert!(
        doc_locked_err.get("hint").is_none() || doc_locked_err["hint"].is_null(),
        "locked doc FORBIDDEN must not receive admins_only policy hint: {doc_locked_err}"
    );

    srv.abort_all();
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
