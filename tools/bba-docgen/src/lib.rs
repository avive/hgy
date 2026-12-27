//! `bba-docgen`: builds the BBA docs site's generated reference from source
//! (docs/agent-docs-site-spec.md §8). Not published; run from the `open/` workspace.

pub mod catalog;
pub mod item_since;
pub mod machine;
pub mod openapi;
pub mod overlays;
pub mod planned;
pub mod render;
pub mod schema_docs;
pub mod schemas;
pub mod vectors;
pub mod versions;

use std::path::Path;

fn validate_version_str(raw: &str, source: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(format!("invalid server version `{raw}` from {source}"));
    }
    Ok(trimmed.to_string())
}

/// Resolves the release version to stamp into generated OpenAPI and `versions.json`.
/// From release `0.1.7`, the server, `hgy`, and docs share `open/Cargo.toml`'s
/// `[workspace.package].version` (`CARGO_PKG_VERSION`), with optional overrides:
/// 1. Explicit `--server-version <ver>` CLI argument.
/// 2. `BBA_SERVER_VERSION` environment variable (when non-empty).
/// 3. This crate's workspace version (`env!("CARGO_PKG_VERSION")`).
pub fn resolve_server_version(explicit: Option<&str>, _docs_site: &Path) -> Result<String, String> {
    if let Some(raw) = explicit {
        return validate_version_str(raw, "--server-version");
    }
    if let Ok(raw) = std::env::var("BBA_SERVER_VERSION")
        && !raw.trim().is_empty()
    {
        return validate_version_str(&raw, "BBA_SERVER_VERSION");
    }
    Ok(env!("CARGO_PKG_VERSION").to_string())
}
