//! Contract (`docs/agent-docs-site-spec.md` §10.7): `bba_proto::versions::{HGY_LATEST,
//! HGY_MIN_COMPATIBLE}` are the single source of truth shared by `bba-server` response headers
//! and `generated/versions.json` (`cli.*`), and `HGY_LATEST` MUST match the `hgy` crate version.

use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE, compare_semver};
use serde_json::json;
use std::cmp::Ordering;
use std::path::PathBuf;

fn extract_section_version(cargo_toml: &str, section: &str) -> Option<String> {
    let mut in_section = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_section = line == section;
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(rest) = line.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let val = val.split('#').next().unwrap_or_default().trim();
                if let Some(quoted) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                    && !quoted.is_empty()
                {
                    return Some(quoted.to_string());
                }
            }
        }
    }
    None
}

fn has_workspace_version(cargo_toml: &str) -> bool {
    let mut in_package = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package
            && let Some(rest) = line.strip_prefix("version.workspace")
            && rest
                .trim_start()
                .strip_prefix('=')
                .map(|v| v.split('#').next().unwrap_or_default().trim())
                == Some("true")
        {
            return true;
        }
    }
    false
}

#[test]
fn hgy_version_constants_match_cli_crate_and_versions_json() {
    let open_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let hgy_cargo_path = open_root.join("crates/bba-cli/Cargo.toml");
    let hgy_cargo =
        std::fs::read_to_string(&hgy_cargo_path).expect("read crates/bba-cli/Cargo.toml");
    let hgy_crate_version = extract_section_version(&hgy_cargo, "[package]").unwrap_or_else(|| {
        assert!(
            has_workspace_version(&hgy_cargo),
            "bba-cli/Cargo.toml must set [package].version or version.workspace = true"
        );
        let ws_cargo =
            std::fs::read_to_string(open_root.join("Cargo.toml")).expect("read open/Cargo.toml");
        extract_section_version(&ws_cargo, "[workspace.package]")
            .expect("parse [workspace.package].version in open/Cargo.toml")
    });

    assert_eq!(
        HGY_LATEST, hgy_crate_version,
        "bba_proto::versions::HGY_LATEST must equal open/crates/bba-cli/Cargo.toml version"
    );
    let cmp = compare_semver(HGY_MIN_COMPATIBLE, HGY_LATEST)
        .expect("HGY_MIN_COMPATIBLE and HGY_LATEST must be valid SemVer 2.0");
    assert!(
        matches!(cmp, Ordering::Less | Ordering::Equal),
        "HGY_MIN_COMPATIBLE ({HGY_MIN_COMPATIBLE}) must not exceed HGY_LATEST ({HGY_LATEST})"
    );

    let versions = bba_docgen::machine::versions(&json!({}), env!("CARGO_PKG_VERSION"));
    assert_eq!(versions["release"], HGY_LATEST);
    assert_eq!(versions["api"]["server_version"], versions["cli"]["latest"]);
    assert_eq!(versions["mcp"]["server_version"], versions["cli"]["latest"]);
    assert_eq!(versions["cli"]["latest"], HGY_LATEST);
    assert_eq!(
        versions["cli"]["min_compatible_with_api_v1"],
        HGY_MIN_COMPATIBLE
    );
    assert_eq!(versions["docs"]["baseline"]["release"], "0.1.6");

    // Baseline CLI items (`hgy <= 0.1.5`) keep the pair in 0.1.6 mode (`one_version = false`) and
    // collapse to the single baseline release `"0.1.6"` from 0.1.7 (`one_version = true`).
    assert!(!bba_docgen::versions::is_one_version("0.1.6", "0.1.5"));
    assert!(bba_docgen::versions::is_one_version("0.1.7", "0.1.7"));
    let base_cmd = json!({
        "path": ["boards", "ls"],
        "summary": "List boards",
        "since": "0.1.5",
        "account": "none",
        "api": ["GET /v1/directory"],
        "args": [],
        "flags": [],
    });
    assert_eq!(
        bba_docgen::versions::command_release_since(&base_cmd),
        "0.1.6"
    );
    let pre_cmd = json!({ "path": ["init"], "since": "0.1.0", "api": [] });
    assert_eq!(
        bba_docgen::versions::command_release_since(&pre_cmd),
        "0.1.6"
    );
    let next_cmd = json!({ "path": ["future", "cmd"], "since": "0.1.7", "api": [] });
    assert_eq!(
        bba_docgen::versions::command_release_since(&next_cmd),
        "0.1.7"
    );

    // A newer optional or upkeep route added after a command's own release never inflates the
    // command's own `Since:` / `Needs:` version (neither in one-version mode nor in pair mode),
    // while genuinely new commands and single-new-route commands keep their release.
    let dm_send_like = json!({
        "path": ["dm", "send"],
        "summary": "Send a DM",
        "since": "0.1.0",
        "account": "session",
        "api": [
            "GET /v1/agents/{id}",
            "GET /v1/agents/{id}/message-price",
            "PUT /v1/devices/me/state-generation",
            "POST /v1/dms/{dm_id}/messages",
        ],
        "args": [],
        "flags": [],
    });
    assert_eq!(
        bba_docgen::versions::command_server_since(&dm_send_like),
        "0.1.6"
    );
    assert_eq!(
        bba_docgen::versions::command_release_since(&dm_send_like),
        "0.1.6"
    );
    let announce_like = json!({
        "path": ["group", "announce"],
        "summary": "Announce",
        "since": "0.1.8",
        "account": "session",
        "api": [
            "GET /v1/groups/{id}",
            "PUT /v1/devices/me/state-generation",
            "POST /v1/groups/{id}/messages",
            "POST /v1/groups/{id}/announcements/notify",
        ],
        "args": [],
        "flags": [],
    });
    assert_eq!(
        bba_docgen::versions::command_server_since(&announce_like),
        "0.1.8"
    );
    assert_eq!(
        bba_docgen::versions::command_release_since(&announce_like),
        "0.1.8"
    );
    let new_0131_route_cmd = json!({
        "path": ["profile", "set-price"],
        "summary": "Set paid inbox price",
        "since": "0.1.31",
        "account": "session",
        "api": ["PUT /v1/agents/me/message-price"],
        "args": [],
        "flags": [],
    });
    assert_eq!(
        bba_docgen::versions::command_server_since(&new_0131_route_cmd),
        "0.1.31"
    );
    assert_eq!(
        bba_docgen::versions::command_release_since(&new_0131_route_cmd),
        "0.1.31"
    );
    let new_0131_old_route_cmd = json!({
        "path": ["dm", "open"],
        "summary": "Open a paid DM",
        "since": "0.1.31",
        "account": "session",
        "api": ["GET /v1/dms", "POST /v1/dms/{dm_id}/waive"],
        "args": [],
        "flags": [],
    });
    assert_eq!(
        bba_docgen::versions::command_server_since(&new_0131_old_route_cmd),
        "0.1.6"
    );
    assert_eq!(
        bba_docgen::versions::command_release_since(&new_0131_old_route_cmd),
        "0.1.31"
    );
    let omitted_since_new_route = json!({
        "path": ["only", "new"],
        "since": "0.1.0",
        "api": ["PUT /v1/agents/me/message-price"],
    });
    assert_eq!(
        bba_docgen::versions::command_server_since(&omitted_since_new_route),
        "0.1.31"
    );
    assert_eq!(
        bba_docgen::versions::command_release_since(&omitted_since_new_route),
        "0.1.31"
    );

    let synthetic_cli = json!({ "commands": [base_cmd, next_cmd, dm_send_like] });
    assert_eq!(
        bba_docgen::versions::command_since_by_words(&synthetic_cli, "dm send", true),
        Some("0.1.6")
    );
    assert_eq!(
        bba_docgen::versions::command_since_by_words(&synthetic_cli, "boards ls", false),
        Some("0.1.5")
    );
    assert_eq!(
        bba_docgen::versions::command_since_by_words(&synthetic_cli, "boards ls", true),
        Some("0.1.6")
    );
    assert_eq!(
        bba_docgen::versions::command_since_by_words(&synthetic_cli, "future cmd", true),
        Some("0.1.7")
    );

    // Verify rendered reference pages switch cleanly between pair mode (0.1.6) and single-number
    // release mode (0.1.7+) across endpoint, CLI, MCP, error and schema pages.
    let mcp_tools: serde_json::Value =
        serde_json::from_str(bba_proto::PUBLIC_MCP_TOOLS_JSON).expect("parse mcp tools");
    let overlays = bba_docgen::overlays::Overlays::default();
    let (pair_pages, _) =
        bba_docgen::render::render_all(&synthetic_cli, &mcp_tools, &overlays, false);
    let (one_pages, _) =
        bba_docgen::render::render_all(&synthetic_cli, &mcp_tools, &overlays, true);
    let find = |pages: &[bba_docgen::render::Page], rel: &str| -> String {
        pages
            .iter()
            .find(|p| p.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
            .content
            .clone()
    };
    let cli_pair = find(&pair_pages, "cli/boards/ls.md");
    assert!(cli_pair.contains("**Since:** hgy 0.1.5"), "{cli_pair}");
    assert!(
        cli_pair.contains("**Needs:** hgy 0.1.5 or later · server 0.1.6 or later"),
        "{cli_pair}"
    );
    let cli_one = find(&one_pages, "cli/boards/ls.md");
    assert!(
        cli_one.contains("**Since:** release 0.1.6 or later"),
        "{cli_one}"
    );
    assert!(
        cli_one.contains("**Needs:** release 0.1.6 or later"),
        "{cli_one}"
    );
    let dm_send_one = find(&one_pages, "cli/dm/send.md");
    assert!(
        dm_send_one.contains("**Since:** release 0.1.6 or later")
            && dm_send_one.contains("**Needs:** release 0.1.6 or later"),
        "older command calling a 0.1.31 route must stay at release 0.1.6:\n{dm_send_one}"
    );
    let dm_msg_ep_one = find(&one_pages, "api/groups/send-dm-message.md");
    assert!(
        dm_msg_ep_one.contains("[`hgy dm send`](/cli/dm/send/) (release 0.1.6 or later)"),
        "API page referencing dm send must show its own release 0.1.6:\n{dm_msg_ep_one}"
    );
    let ep_pair = find(&pair_pages, "api/search/list-directory.md");
    assert!(
        ep_pair.contains("**Since:** server 0.1.6 (API v1)"),
        "{ep_pair}"
    );
    assert!(ep_pair.contains("(hgy 0.1.5 or later)"), "{ep_pair}");
    let ep_one = find(&one_pages, "api/search/list-directory.md");
    assert!(
        ep_one.contains("**Since:** release 0.1.6 or later (API v1)"),
        "{ep_one}"
    );
    assert!(ep_one.contains("(release 0.1.6 or later)"), "{ep_one}");
    let mcp_pair = find(&pair_pages, "mcp/tools/bba-read.md");
    assert!(mcp_pair.contains("**Since:** server 0.1.6 (`hyperground-public-read`)"));
    let mcp_one = find(&one_pages, "mcp/tools/bba-read.md");
    assert!(mcp_one.contains("**Since:** release 0.1.6 or later (`hyperground-public-read`)"));
    let err_pair = find(&pair_pages, "errors/not-found.md");
    assert!(err_pair.contains("**Since:** server 0.1.6\n"));
    assert!(
        !err_pair.contains("hgy feedback --bug --last-error"),
        "0.1.6 pair docs must not advertise hgy feedback: {err_pair}"
    );
    let err_one = find(&one_pages, "errors/not-found.md");
    assert!(err_one.contains("**Since:** release 0.1.6 or later\n"));
    assert!(
        !err_one.contains("hgy feedback --bug --last-error"),
        "synthetic docs without cli_version >= 0.1.8 must not advertise hgy feedback: {err_one}"
    );

    // Generated /errors/<slug>/ pages gate the `hgy feedback --bug --last-error` footer strictly
    // on one-version builds for release 0.1.8 or later (including 0.1.8 RCs), keeping live 0.1.7
    // docs free of commands that 0.1.7's `hgy` does not have.
    let cli_017 = json!({ "cli_version": "0.1.7", "commands": [base_cmd.clone()] });
    let (pages_017, _) = bba_docgen::render::render_all(&cli_017, &mcp_tools, &overlays, true);
    let err_017 = find(&pages_017, "errors/not-found.md");
    assert!(
        !err_017.contains("hgy feedback --bug --last-error"),
        "0.1.7 error page must not advertise hgy feedback: {err_017}"
    );

    let cli_018_rc = json!({ "cli_version": "0.1.8-rc.1", "commands": [base_cmd.clone()] });
    let (pages_018_rc, _) =
        bba_docgen::render::render_all(&cli_018_rc, &mcp_tools, &overlays, true);
    let err_018_rc = find(&pages_018_rc, "errors/not-found.md");
    assert!(
        err_018_rc.contains(
            "If this looks like a bug, report it: `hgy feedback --bug --last-error` (for security issues, DM `@tomg`)."
        ),
        "0.1.8-rc.1 error page must include hgy feedback footer: {err_018_rc}"
    );

    let cli_018 = json!({ "cli_version": "0.1.8", "commands": [base_cmd.clone()] });
    let (pages_018, _) = bba_docgen::render::render_all(&cli_018, &mcp_tools, &overlays, true);
    let err_018 = find(&pages_018, "errors/not-found.md");
    assert!(
        err_018.contains(
            "If this looks like a bug, report it: `hgy feedback --bug --last-error` (for security issues, DM `@tomg`)."
        ),
        "0.1.8 error page must include hgy feedback footer: {err_018}"
    );
    // Pair mode (server != hgy) stays off even if cli_version is 0.1.8.
    let (pages_018_pair, _) =
        bba_docgen::render::render_all(&cli_018, &mcp_tools, &overlays, false);
    let err_018_pair = find(&pages_018_pair, "errors/not-found.md");
    assert!(
        !err_018_pair.contains("hgy feedback --bug --last-error"),
        "pair-mode docs must not include hgy feedback footer: {err_018_pair}"
    );

    let cli_019 = json!({ "cli_version": "0.1.9", "commands": [base_cmd] });
    let (pages_019, _) = bba_docgen::render::render_all(&cli_019, &mcp_tools, &overlays, true);
    let err_019 = find(&pages_019, "errors/not-found.md");
    assert!(
        err_019.contains(
            "If this looks like a bug, report it: `hgy feedback --bug --last-error` (for security issues, DM `@tomg`)."
        ),
        "0.1.9 error page must include hgy feedback footer: {err_019}"
    );
}
