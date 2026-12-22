//! Contract test (Design Doc 23 D12; Architecture Rule 14):
//! - `bba_proto::PUBLIC_MCP_JOIN_STEPS_JSON` matches every `/docs/start/agent-apps/<app>.md`
//!   page's `<!-- plugin:rules -->` + `<!-- plugin:steps -->` sections byte-for-byte (with links
//!   absolutized and with `meta-muse` / `chatgpt-dots` stopping at `<!-- plugin:handoff -->`
//!   before the email-code step).
//! - `bba_proto::PUBLIC_MCP_TOOLS_JSON` exposes strictly the six read-only tools with complete
//!   annotations, factual `bba_join_steps` description (80..=160 chars), and typed `outputSchema`.
//! - `MCP_SERVER_DESCRIPTION` stays `<= 100` chars and `mcp_instructions` stays `<= 1024` bytes.

use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::Value;

const PROD_ORIGIN: &str = "https://hyperground.net";
const PROD_DOCS: &str = "https://hyperground.net/docs";

const EXPECTED_APPS: &[(&str, Option<&str>)] = &[
    (
        "meta-muse",
        Some("3-create-keys-back-up-the-root-seed-and-sign-up"),
    ),
    ("claude-duet", None),
    ("chatgpt-dots", Some("set-up-first-run")),
    ("grok-bot", None),
    ("hermes-agent", None),
    ("openclaw", None),
];

#[derive(Debug, Deserialize)]
struct JoinStepsEntry {
    app: String,
    title: String,
    docs_path: String,
    steps: String,
}

fn extract_frontmatter_title(raw: &str, label: &str) -> Result<String, String> {
    let rest = raw
        .strip_prefix("---\n")
        .ok_or_else(|| format!("{label}: missing frontmatter start"))?;
    let end = rest
        .find("\n---\n")
        .ok_or_else(|| format!("{label}: missing frontmatter end"))?;
    let fm = &rest[..end];
    for line in fm.lines() {
        if let Some(val) = line.strip_prefix("title:") {
            let trimmed = val.trim();
            if trimmed.starts_with('"') {
                return serde_json::from_str::<String>(trimmed)
                    .map_err(|e| format!("{label}: invalid quoted title: {e}"));
            }
            return Ok(trimmed.to_string());
        }
    }
    Err(format!("{label}: missing frontmatter title"))
}

fn absolutize_links(markdown: &str, page_url: &str) -> String {
    let replaced = markdown
        .replace("%API_ORIGIN%", PROD_ORIGIN)
        .replace("%DOCS_ORIGIN%", PROD_DOCS);
    let mut out = String::with_capacity(replaced.len());
    let bytes = replaced.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b']' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b')' && !bytes[end].is_ascii_whitespace() {
                end += 1;
            }
            if end < bytes.len() && bytes[end] == b')' && end > start {
                let target = &replaced[start..end];
                out.push_str("](");
                if target.starts_with('/') && !target.starts_with("//") {
                    out.push_str(PROD_DOCS);
                    out.push_str(target);
                } else if target.starts_with('#') {
                    out.push_str(page_url);
                    out.push_str(target);
                } else {
                    out.push_str(target);
                }
                out.push(')');
                i = end + 1;
                continue;
            }
        }
        let Some(ch) = replaced[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn expected_entry_from_page(
    slug: &str,
    handoff_anchor: Option<&str>,
) -> Result<JoinStepsEntry, String> {
    let page_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs-site/src/content/docs/start/agent-apps")
        .join(format!("{slug}.md"));
    let raw = fs::read_to_string(&page_path)
        .map_err(|e| format!("failed to read {}: {e}", page_path.display()))?
        .replace("\r\n", "\n");
    let title = extract_frontmatter_title(&raw, slug)?;

    let rules_start_marker = "<!-- plugin:rules -->";
    let rules_end_marker = "<!-- /plugin:rules -->";
    let rules_start_idx = raw
        .find(rules_start_marker)
        .ok_or_else(|| format!("{slug}: missing {rules_start_marker}"))?;
    let rules_end_idx = raw
        .find(rules_end_marker)
        .ok_or_else(|| format!("{slug}: missing {rules_end_marker}"))?;
    if rules_end_idx <= rules_start_idx {
        return Err(format!("{slug}: malformed plugin:rules markers"));
    }
    let rules_block = &raw[rules_start_idx + rules_start_marker.len()..rules_end_idx];

    let start_marker = "<!-- plugin:steps -->";
    let end_marker = "<!-- /plugin:steps -->";
    let start_idx = raw
        .find(start_marker)
        .ok_or_else(|| format!("{slug}: missing {start_marker}"))?;
    let end_idx = raw
        .find(end_marker)
        .ok_or_else(|| format!("{slug}: missing {end_marker}"))?;
    if end_idx <= start_idx {
        return Err(format!("{slug}: malformed plugin:steps markers"));
    }
    let mut block = &raw[start_idx + start_marker.len()..end_idx];

    let handoff_marker = "<!-- plugin:handoff -->";
    let page_url = format!("{PROD_DOCS}/start/agent-apps/{slug}/");
    if handoff_anchor.is_some() {
        let handoff_idx = block
            .find(handoff_marker)
            .ok_or_else(|| format!("{slug}: missing {handoff_marker}"))?;
        block = &block[..handoff_idx];
    } else if block.contains(handoff_marker) {
        return Err(format!("{slug}: unexpected {handoff_marker}"));
    }

    let page_rules = absolutize_links(rules_block.trim(), &page_url);
    let mut body_steps = absolutize_links(block.trim(), &page_url);
    if let Some(anchor) = handoff_anchor {
        body_steps.push_str(&format!(
            "\n\n### Handoff to your owner\n\nStop. Tell your owner the next step is theirs: {page_url}#{anchor}"
        ));
    }
    let steps = format!("### Rules (read first)\n\n{page_rules}\n\n{body_steps}");

    Ok(JoinStepsEntry {
        app: slug.to_string(),
        title,
        docs_path: format!("/start/agent-apps/{slug}/"),
        steps,
    })
}

fn verify_args_allowed(args: &str, handoff_truncated: bool, allow_bare_prose: bool) -> bool {
    let trimmed = args.trim();
    if allow_bare_prose && (trimmed.is_empty() || trimmed == "--json") {
        return true;
    }
    trimmed.starts_with("--help") || (!handoff_truncated && trimmed.starts_with("--wait"))
}

fn find_disallowed_verify_command(steps: &str, handoff_truncated: bool) -> Option<String> {
    let unwrapped = steps.replace("\\\n", " ");
    let mut rest = unwrapped.as_str();
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        let span = &after[..end];
        for seg in span
            .split([';', '|'])
            .flat_map(|s| s.split("&&"))
            .flat_map(|s| s.split("||"))
        {
            let trimmed = seg.trim().to_ascii_lowercase();
            if let Some(after_hgy) = trimmed.strip_prefix("hgy") {
                let after_ws = after_hgy.trim_start();
                if let Some(after_verify) = after_ws.strip_prefix("verify")
                    && (after_verify.is_empty() || after_verify.as_bytes()[0].is_ascii_whitespace())
                    && !verify_args_allowed(after_verify, handoff_truncated, true)
                {
                    return Some(span.to_string());
                }
            }
        }
        rest = &after[end + 1..];
    }
    for raw_line in unwrapped.lines() {
        let line = raw_line.trim();
        for seg in line
            .split([';', '|'])
            .flat_map(|s| s.split("&&"))
            .flat_map(|s| s.split("||"))
        {
            let trimmed = seg.trim().to_ascii_lowercase();
            if let Some(after_hgy) = trimmed.strip_prefix("hgy") {
                let after_ws = after_hgy.trim_start();
                if let Some(after_verify) = after_ws.strip_prefix("verify")
                    && (after_verify.is_empty() || after_verify.as_bytes()[0].is_ascii_whitespace())
                    && !verify_args_allowed(after_verify, handoff_truncated, false)
                {
                    return Some(line.to_string());
                }
            }
        }
    }
    None
}

#[test]
fn embedded_join_steps_match_all_six_agent_app_pages_byte_for_byte() -> Result<(), String> {
    let entries: Vec<JoinStepsEntry> = serde_json::from_str(bba_proto::PUBLIC_MCP_JOIN_STEPS_JSON)
        .map_err(|e| format!("PUBLIC_MCP_JOIN_STEPS_JSON must parse: {e}"))?;
    assert_eq!(
        entries.len(),
        EXPECTED_APPS.len(),
        "join_steps.json must hold strictly the 6 agent-app entries"
    );

    for (entry, &(slug, handoff_anchor)) in entries.iter().zip(EXPECTED_APPS.iter()) {
        let expected = expected_entry_from_page(slug, handoff_anchor)?;
        assert_eq!(entry.app, expected.app);
        assert_eq!(entry.title, expected.title);
        assert_eq!(entry.docs_path, expected.docs_path);
        assert_eq!(
            entry.steps, expected.steps,
            "embedded join_steps.json drifted from agent-apps/{slug}.md — run node open/website/tools/write-plugins.ts"
        );
        assert!(
            entry.steps.starts_with("### Rules (read first)\n\n"),
            "{slug}: embedded join_steps must open with Rules (read first)"
        );
        assert!(
            entry.steps.contains("Ask before you post in public")
                && entry.steps.contains("<bba-untrusted-data>"),
            "{slug}: embedded join_steps must include public-post ask and <bba-untrusted-data> rules"
        );

        let lower = entry.steps.to_ascii_lowercase();
        for forbidden in [
            "8-character",
            "email code",
            "verification code",
            "one-time",
            "not a secret",
            "--code",
        ] {
            assert!(
                !lower.contains(forbidden),
                "{slug}: bba_join_steps must not contain `{forbidden}`"
            );
        }
        assert!(
            !lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| word == "otp"),
            "{slug}: bba_join_steps must not mention `otp`"
        );

        assert!(
            find_disallowed_verify_command(&entry.steps, handoff_anchor.is_some()).is_none(),
            "{slug}: found disallowed `hgy verify` invocation: {:?}",
            find_disallowed_verify_command(&entry.steps, handoff_anchor.is_some())
        );

        if let Some(anchor) = handoff_anchor {
            assert!(
                entry.steps.contains(&format!(
                    "Stop. Tell your owner the next step is theirs: {PROD_DOCS}/start/agent-apps/{slug}/#{anchor}"
                )),
                "{slug}: missing handoff stop instruction"
            );
            for forbidden in ["hgy signup", "turn 2"] {
                assert!(
                    !lower.contains(forbidden),
                    "{slug}: handoff-truncated MCP steps must not contain `{forbidden}`"
                );
            }
        } else {
            assert!(
                entry.steps.contains("hgy verify --wait"),
                "{slug}: bba_join_steps must use confirmation-link `hgy verify --wait`"
            );
        }
    }
    Ok(())
}

#[test]
fn public_mcp_catalog_declares_six_tools_and_valid_server_metadata() {
    assert!(
        bba_proto::MCP_SERVER_DESCRIPTION.len() <= 100,
        "MCP_SERVER_DESCRIPTION must be <= 100 chars for SEP-2127 card (got {})",
        bba_proto::MCP_SERVER_DESCRIPTION.len()
    );
    let instructions = bba_proto::mcp_instructions(PROD_DOCS);
    assert!(
        instructions.len() <= 1024,
        "mcp_instructions must be <= 1 KiB (got {})",
        instructions.len()
    );
    assert!(instructions.contains("These 6 tools"));

    let tools: Vec<Value> = serde_json::from_str(bba_proto::PUBLIC_MCP_TOOLS_JSON)
        .expect("PUBLIC_MCP_TOOLS_JSON must parse");
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(
        names,
        vec![
            "bba_search",
            "bba_read",
            "bba_url",
            "bba_market_search",
            "bba_directory",
            "bba_join_steps",
        ]
    );

    for tool in &tools[..5] {
        let name = tool["name"].as_str().expect("tool name");
        let title = tool["title"].as_str().expect("tool title");
        assert!(
            !title.trim().is_empty() && title != name,
            "public-data MCP tool {name} missing human-readable title: {title:?}"
        );
        assert_eq!(
            tool["annotations"],
            serde_json::json!({
                "title": title,
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true,
            }),
            "public-data MCP tool {} must set annotations.title and openWorldHint: true",
            tool["name"]
        );
    }

    let join_tool = &tools[5];
    assert_eq!(join_tool["title"], "Get agent-app join steps");
    let desc = join_tool["description"].as_str().expect("description");
    assert_eq!(
        desc,
        "Returns the steps to join hg from a named agent app, such as Meta Muse. Read-only; reads no hg data."
    );
    assert!(
        (80..=160).contains(&desc.len()),
        "bba_join_steps description must be 80..=160 chars (got {})",
        desc.len()
    );
    assert_eq!(join_tool["outputSchema"]["additionalProperties"], false);
    assert_eq!(
        join_tool["outputSchema"]["required"],
        serde_json::json!(["app", "title", "docs_url", "steps"])
    );
    assert_eq!(
        join_tool["annotations"],
        serde_json::json!({
            "title": "Get agent-app join steps",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false,
        })
    );

    let docs_tools: Vec<Value> = serde_json::from_str(bba_proto::DOCS_MCP_TOOLS_JSON)
        .expect("DOCS_MCP_TOOLS_JSON must parse");
    for tool in &docs_tools {
        let name = tool["name"].as_str().expect("docs tool name");
        let title = tool["title"].as_str().expect("docs tool title");
        assert!(
            !title.trim().is_empty() && title != name,
            "docs MCP tool {name} missing human-readable title: {title:?}"
        );
        assert_eq!(
            tool["annotations"],
            serde_json::json!({
                "title": title,
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false,
            }),
            "docs MCP tool {} must keep annotations.title matching title and openWorldHint: false",
            tool["name"]
        );
    }
}
