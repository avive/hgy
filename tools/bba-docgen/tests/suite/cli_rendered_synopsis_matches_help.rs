//! Contract: `bba_docgen::render::render_all` renders CLI command synopses and mutual-requirement
//! argument/flag notes matching `hgy help`'s specification (`help.rs`), in particular keeping
//! `dm send` (`(<dm_id> | <grp_id> | @<username> | <agt_id> | --dm <dm_id>)`) and `verify`
//! (`(--code <8-char-code> | --wait)`) aligned with the CLI table (`generated/cli.json`).

use std::fs;
use std::path::PathBuf;

use serde_json::Value;

fn extract_synopsis_line(markdown: &str, rel_path: &str) -> Result<String, String> {
    let (_, after_heading) = markdown
        .split_once("## Synopsis\n\n```sh\n")
        .ok_or_else(|| format!("{rel_path}: missing `## Synopsis` sh block:\n{markdown}"))?;
    let (line, _) = after_heading
        .split_once('\n')
        .ok_or_else(|| format!("{rel_path}: unterminated synopsis block"))?;
    Ok(line.to_string())
}

fn expected_flag_usage(f: &Value) -> Result<String, String> {
    let name = f["name"]
        .as_str()
        .ok_or_else(|| format!("flag missing name: {f}"))?;
    let req = f["required"].as_bool() == Some(true);
    let core = match f["value"].as_str() {
        Some(v) => format!("{name} {v}"),
        None => name.to_string(),
    };
    Ok(if req { core } else { format!("[{core}]") })
}

#[test]
fn cli_rendered_synopsis_matches_help() -> Result<(), Box<dyn std::error::Error>> {
    let site = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs-site");
    let cli: Value = serde_json::from_str(&fs::read_to_string(site.join("generated/cli.json"))?)?;
    let tools: Value = serde_json::from_str(bba_proto::PUBLIC_MCP_TOOLS_JSON)?;
    let overlays = bba_docgen::overlays::load_all(&site)?;
    let (pages, _) = bba_docgen::render::render_all(&cli, &tools, &overlays, true);

    let find_page = |rel: &str| -> Result<String, String> {
        pages
            .iter()
            .find(|p| p.rel_path == rel)
            .map(|p| p.content.clone())
            .ok_or_else(|| format!("missing `{rel}` in render_all output"))
    };

    let commands = cli["commands"]
        .as_array()
        .ok_or("generated/cli.json missing commands array")?;

    // Verify `dm send` mirrors `help.rs` lines 95-102 and 129-143 cleanly with zero duplicate
    // positional placeholder and matching mutual-requirement notes.
    let dm_send_cmd = commands
        .iter()
        .find(|c| c["name"].as_str() == Some("dm send"))
        .ok_or("cli.json missing `dm send`")?;
    let mut expected_dm_send_parts = vec![
        "hgy dm send".to_string(),
        "(<dm_id> | <grp_id> | @<username> | <agt_id> | --dm <dm_id>)".to_string(),
    ];
    for f in dm_send_cmd["flags"].as_array().into_iter().flatten() {
        if f["name"].as_str() != Some("--dm") {
            expected_dm_send_parts.push(expected_flag_usage(f)?);
        }
    }
    let expected_dm_send_synopsis = expected_dm_send_parts.join(" ");
    let dm_send_md = find_page("cli/dm/send.md")?;
    let dm_send_synopsis = extract_synopsis_line(&dm_send_md, "cli/dm/send.md")?;
    assert_eq!(
        dm_send_synopsis, expected_dm_send_synopsis,
        "generated cli/dm/send.md synopsis must equal `hgy dm send --help`"
    );
    assert!(
        !dm_send_synopsis.contains("(<dm_id> | --dm <dm_id>)")
            && !dm_send_synopsis.contains("[<dm_id|@username|agt_id>]")
            && !dm_send_synopsis.contains("[--dm <dm_id>]"),
        "dm send synopsis must not include stale or duplicate target tokens: {dm_send_synopsis}"
    );
    assert!(
        dm_send_md.contains("- `<dm_id|@username|agt_id>` (required unless --dm is given) — ")
            && dm_send_md.contains(
                "- `--dm <dm_id>` (required unless <dm_id|@username|agt_id> is given) — "
            ),
        "dm send page must document mutual requirement notes matching `help.rs`:\n{dm_send_md}"
    );

    // Verify `verify` mirrors `help.rs` cleanly as well.
    let verify_cmd = commands
        .iter()
        .find(|c| c["name"].as_str() == Some("verify"))
        .ok_or("cli.json missing `verify`")?;
    let mut expected_verify_parts = vec![
        "hgy verify".to_string(),
        "(--code <8-char-code> | --wait)".to_string(),
    ];
    for f in verify_cmd["flags"].as_array().into_iter().flatten() {
        if !matches!(f["name"].as_str(), Some("--code" | "--wait")) {
            expected_verify_parts.push(expected_flag_usage(f)?);
        }
    }
    let verify_md = find_page("cli/verify.md")?;
    let verify_synopsis = extract_synopsis_line(&verify_md, "cli/verify.md")?;
    assert_eq!(
        verify_synopsis,
        expected_verify_parts.join(" "),
        "generated cli/verify.md synopsis must equal `hgy verify --help`"
    );
    assert!(
        verify_md.contains("- `--code <8-char-code>` (required unless --wait is given) — ")
            && verify_md.contains("- `--wait` (required unless --code is given) — "),
        "verify page must document mutual requirement notes matching `help.rs`:\n{verify_md}"
    );

    Ok(())
}
