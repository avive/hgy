//! Hand-written prose overlays for generated pages (docs/agent-docs-site-spec.md §8.2, §5.4):
//! endpoint overlays in `open/docs-site/overlays/api/<operation_id>.md` and error-code overlays
//! in `open/docs-site/overlays/errors/<code-kebab>.md` (`## What it means`, `## How to fix it`).
//!
//! An overlay holds up to three `## ` sections, in any order:
//! - `## Example`: a `curl` block, then an `hgy` block or a sentence naming the `hgy` command(s)
//!   that call the route automatically (or the line "No CLI equivalent." only when no CLI command
//!   in `cli.json` calls the route);
//! - `## Response example`: one `json` block with a realistic success body;
//! - `## Behavior and limits`: prose on gate stages, rate limits, CAS, body limits and side effects.
//!
//! Any other heading is rejected, so a typo cannot silently drop prose. The examples are checked
//! against the `bba-proto` schemas by `tests/suite/examples_validate_against_schemas.rs`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// The parsed sections of one endpoint overlay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overlay {
    pub example: Option<String>,
    pub response_example: Option<String>,
    pub behavior: Option<String>,
}

pub const SECTIONS: [&str; 3] = ["Example", "Response example", "Behavior and limits"];

/// The parsed sections of one error-code overlay (`overlays/errors/<code-kebab>.md`,
/// docs/agent-docs-site-spec.md §5.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorOverlay {
    pub meaning: Option<String>,
    pub fix: Option<String>,
}

pub const ERROR_SECTIONS: [&str; 2] = ["What it means", "How to fix it"];

/// Every overlay under a docs-site directory.
#[derive(Debug, Clone, Default)]
pub struct Overlays {
    /// Endpoint overlays keyed by operation ID.
    pub api: BTreeMap<String, Overlay>,
    /// Error overlays keyed by docs slug (`rate-limited`).
    pub errors: BTreeMap<String, ErrorOverlay>,
}

/// Splits Markdown into `## ` sections, accepting only `allowed` headings, each at most once
/// and non-empty. Headings inside fenced code blocks are ignored.
pub fn parse_sections(text: &str, allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut buf = String::new();
    let mut in_fence = false;
    let mut flush = |name: &Option<String>, buf: &mut String| -> Result<(), String> {
        let body = buf.trim().to_string();
        buf.clear();
        let Some(name) = name else {
            return if body.is_empty() {
                Ok(())
            } else {
                Err("text before the first `## ` section".into())
            };
        };
        if !allowed.contains(&name.as_str()) {
            return Err(format!(
                "unknown section `## {name}` (allowed: {})",
                allowed.join(", ")
            ));
        }
        if body.is_empty() {
            return Err(format!("section `## {name}` is empty"));
        }
        if out.insert(name.clone(), body).is_some() {
            return Err(format!("section `## {name}` appears twice"));
        }
        Ok(())
    };
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
        }
        if !in_fence && let Some(name) = line.strip_prefix("## ") {
            flush(&current, &mut buf)?;
            current = Some(name.trim().to_string());
            continue;
        }
        buf.push_str(line);
        buf.push('\n');
    }
    flush(&current, &mut buf)?;
    Ok(out)
}

/// Splits an endpoint overlay into its known sections.
pub fn parse(text: &str) -> Result<Overlay, String> {
    let mut m = parse_sections(text, &SECTIONS)?;
    Ok(Overlay {
        example: m.remove("Example"),
        response_example: m.remove("Response example"),
        behavior: m.remove("Behavior and limits"),
    })
}

/// Splits an error overlay into its known sections.
pub fn parse_error(text: &str) -> Result<ErrorOverlay, String> {
    let mut m = parse_sections(text, &ERROR_SECTIONS)?;
    Ok(ErrorOverlay {
        meaning: m.remove("What it means"),
        fix: m.remove("How to fix it"),
    })
}

fn load_dir<T>(
    dir: &Path,
    parse: fn(&str) -> Result<T, String>,
) -> Result<BTreeMap<String, T>, String> {
    let mut out = BTreeMap::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_none_or(|e| e != "md") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let parsed = parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        out.insert(id.to_string(), parsed);
    }
    Ok(out)
}

/// Loads every `overlays/api/*.md` under a docs-site directory, keyed by operation ID.
pub fn load(docs_site: &Path) -> Result<BTreeMap<String, Overlay>, String> {
    load_dir(&docs_site.join("overlays/api"), parse)
}

/// Loads every overlay (endpoints and error codes) under a docs-site directory.
pub fn load_all(docs_site: &Path) -> Result<Overlays, String> {
    Ok(Overlays {
        api: load(docs_site)?,
        errors: load_dir(&docs_site.join("overlays/errors"), parse_error)?,
    })
}

/// The contents of every fenced block in `section` whose info string starts with `lang`.
pub fn fenced_blocks(section: &str, lang: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in section.lines() {
        let trimmed = line.trim_start();
        match (&mut current, trimmed.strip_prefix("```")) {
            (None, Some(info)) => {
                if info.trim().starts_with(lang) {
                    current = Some(String::new());
                } else {
                    current = Some("\u{0}skip".into());
                }
            }
            (Some(buf), Some(_)) => {
                if !buf.starts_with('\u{0}') {
                    blocks.push(std::mem::take(buf));
                }
                current = None;
            }
            (Some(buf), None) => {
                if !buf.starts_with('\u{0}') {
                    buf.push_str(line);
                    buf.push('\n');
                }
            }
            (None, None) => {}
        }
    }
    blocks
}

/// The JSON body passed to `curl -d '…'` in a shell block, if any.
pub fn curl_body(sh: &str) -> Option<&str> {
    let start = sh.find("-d '")? + 4;
    let end = sh[start..].find('\'')? + start;
    Some(&sh[start..end])
}
