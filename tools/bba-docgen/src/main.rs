//! `bba-docgen catalog` prints the route catalog as JSON.
//! `bba-docgen generate --docs-site <dir> --cli-json <file> [--server-version <ver>]` writes the
//! generated reference pages, `generated/reference-nav.json`, `openapi.json` and the machine files
//! (`mcp-tools.json`, `errors.json`, `versions.json`) into the docs site, removing stale generated
//! pages.
//! `bba-docgen vectors --out <dir>` writes the signing test vectors (one JSON file per label),
//! keeping committed signatures whose message bytes are unchanged.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn arg_str<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn arg_value(args: &[String], flag: &str) -> Option<PathBuf> {
    arg_str(args, flag).map(PathBuf::from)
}

/// Generated pages are recognised by their `source: generated` front matter line.
fn existing_generated(
    content_dir: &Path,
    dir: &Path,
    out: &mut BTreeSet<PathBuf>,
) -> std::io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            existing_generated(content_dir, &path, out)?;
        } else if path.extension().is_some_and(|e| e == "md")
            && fs::read_to_string(&path)?.contains("\nsource: generated\n")
            && let Ok(rel) = path.strip_prefix(content_dir)
        {
            out.insert(rel.to_path_buf());
        }
    }
    Ok(())
}

fn generate(args: &[String]) -> Result<String, String> {
    let site = arg_value(args, "--docs-site").ok_or("missing --docs-site <dir>")?;
    let cli_json = arg_value(args, "--cli-json")
        .ok_or("missing --cli-json <file> (from `hgy help --all --format json`)")?;
    let cli: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(&cli_json).map_err(|e| format!("{}: {e}", cli_json.display()))?,
    )
    .map_err(|e| format!("{}: {e}", cli_json.display()))?;
    let tools: serde_json::Value = serde_json::from_str(bba_proto::PUBLIC_MCP_TOOLS_JSON)
        .map_err(|e| format!("MCP tool catalog: {e}"))?;

    let overlays = bba_docgen::overlays::load_all(&site)?;
    let server_version =
        bba_docgen::resolve_server_version(arg_str(args, "--server-version"), &site)?;
    bba_docgen::catalog::set_built_release(&server_version);
    let hgy_version = cli["cli_version"]
        .as_str()
        .unwrap_or(bba_proto::versions::HGY_LATEST);
    let one_version = bba_docgen::versions::is_one_version(&server_version, hgy_version);
    let (pages, nav) = bba_docgen::render::render_all(&cli, &tools, &overlays, one_version);
    let content_dir = site.join("src/content/docs");
    let mut stale = BTreeSet::new();
    for sub in ["api", "cli", "mcp", "errors"] {
        existing_generated(&content_dir, &content_dir.join(sub), &mut stale)
            .map_err(|e| e.to_string())?;
    }
    let mut written = 0;
    for page in &pages {
        let target = content_dir.join(&page.rel_path);
        stale.remove(Path::new(&page.rel_path));
        if fs::read_to_string(&target).ok().as_deref() == Some(page.content.as_str()) {
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&target, &page.content).map_err(|e| format!("{}: {e}", target.display()))?;
        written += 1;
    }
    for rel in &stale {
        fs::remove_file(content_dir.join(rel)).map_err(|e| e.to_string())?;
    }
    let openapi = bba_docgen::openapi::build(&cli, &server_version)?;
    let openapi_path = site.join("generated/openapi.json");
    let openapi_text = serde_json::to_string_pretty(&openapi).map_err(|e| e.to_string())? + "\n";
    fs::write(&openapi_path, openapi_text)
        .map_err(|e| format!("{}: {e}", openapi_path.display()))?;
    for (name, value) in [
        ("feeds.schema.json", bba_docgen::machine::feeds_schema()),
        ("mcp-tools.json", bba_docgen::machine::mcp_tools(&tools)),
        ("errors.json", bba_docgen::machine::errors()),
        (
            "versions.json",
            bba_docgen::machine::versions(&cli, &server_version),
        ),
    ] {
        let path = site.join("generated").join(name);
        let text = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())? + "\n";
        fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let nav_path = site.join("generated/reference-nav.json");
    let nav_text = serde_json::to_string_pretty(&nav).map_err(|e| e.to_string())? + "\n";
    fs::write(&nav_path, nav_text).map_err(|e| format!("{}: {e}", nav_path.display()))?;
    Ok(format!(
        "{} pages ({written} changed, {} stale removed)",
        pages.len(),
        stale.len()
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("catalog") => {
            serde_json::to_string_pretty(bba_docgen::catalog::ROUTES).map_err(|e| e.to_string())
        }
        Some("generate") => generate(&args[2..]),
        Some("vectors") => arg_value(&args[2..], "--out")
            .ok_or_else(|| "missing --out <dir>".to_string())
            .and_then(|dir| bba_docgen::vectors::generate(&dir))
            .map(|(written, signed)| {
                format!("signing vectors: {written} file(s) written, {signed} new signature(s)")
            }),
        _ => Err("usage: bba-docgen catalog | bba-docgen generate --docs-site <dir> --cli-json <file> [--server-version <ver>] | bba-docgen vectors --out <dir>"
            .to_string()),
    };
    match result {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("bba-docgen: {e}");
            ExitCode::FAILURE
        }
    }
}
